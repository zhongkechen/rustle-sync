// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileTimes, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    Arc, Mutex, OnceLock, RwLock,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use rustix::fs::{self as unix, Mode, OFlags};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::bencode::{bytes, decode, dict, encode, int, Dict, Value};
use crate::crypto::{
    link_destination, path_value, random, read_path, safe_component, RelativePath, ShareKey,
};
use crate::transfer::{content_hash, make_info, Upload};
use crate::wire::{Credential, PeerId};

mod archive;
pub(crate) use archive::ArchiveDestinationExcluded;
mod partial;
mod posix_acl;
mod staging;
pub(crate) use staging::drain_local_staging;
mod stored_index;
pub(crate) use stored_index::StoredIndex;
mod root_identity;
pub(crate) use root_identity::RootIdentity;
mod selective;
mod streams;
mod volume;
#[cfg(any(windows, test))]
pub(crate) mod windows_paths;
pub(crate) use volume::VolumeBehavior;

pub(crate) use partial::{next_partial_data, stage_name, verified_range, Pieces};
pub(crate) use selective::{read_marker_file, Preferences};
pub(crate) use streams::StreamRules;

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn save(path: &Path, value: &[u8]) -> Result<()> {
    let parent = path.parent().context("state file has no parent")?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(value)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn visible_name(name: &[u8]) -> bool {
    safe_component(name)
        && !matches!(
            name,
            b".sync"
                | b".SyncID"
                | b".SyncIgnore"
                | b".SyncArchive"
                | b"transfer_job_commit"
                | b"root_acl_entry"
        )
        && !name.starts_with(b".sync.")
        && !name.starts_with(b".rustle-sync-")
        && !name.ends_with(b".!sync")
        && !name.ends_with(b".bts")
}

fn live_logical_path(folder: &Folder, record: &Record) -> Result<Option<RelativePath>> {
    let logical = folder.key.logical(record.entry.field("main")?)?;
    if logical.num("state")? != 1 {
        return Ok(None);
    }
    Ok(Some(read_path(logical.field("path")?)?))
}

fn preserve_wire_path(
    disk_path: &[Vec<u8>],
    live_paths: &[RelativePath],
    volume: VolumeBehavior,
) -> RelativePath {
    let mut mapped = Vec::new();
    for (depth, part) in disk_path.iter().enumerate() {
        if live_paths
            .iter()
            .any(|path| path.len() > depth && path[..depth] == mapped && path[depth] == *part)
        {
            mapped.push(part.clone());
            continue;
        }
        let preserved = live_paths.iter().find_map(|path| {
            (path.len() > depth
                && path[..depth] == mapped
                && volume.normalization_only(&path[depth], part))
            .then(|| path[depth].clone())
        });
        mapped.push(preserved.unwrap_or_else(|| part.clone()));
    }
    mapped
}

fn equivalent_live_path(
    path: &[Vec<u8>],
    live_paths: &[RelativePath],
    volume: VolumeBehavior,
) -> Option<RelativePath> {
    live_paths.iter().find_map(|candidate| {
        (candidate.len() == path.len()
            && candidate != path
            && candidate
                .iter()
                .zip(path.iter())
                .all(|(left, right)| volume.equivalent(left, right))
            && candidate
                .iter()
                .zip(path.iter())
                .any(|(left, right)| !volume.normalization_only(left, right)))
        .then(|| candidate.clone())
    })
}

fn share_file_location<'a>(root: &Path, path: &'a [Vec<u8>]) -> Result<(OpenDirectory, &'a [u8])> {
    let (name, parents) = path.split_last().context("missing file name")?;
    let mut directory = OpenDirectory::root(root)?;
    for part in parents {
        ensure!(crate::crypto::safe_component(part), "unsafe source path");
        directory = directory.child(part, false)?;
    }
    ensure!(
        crate::crypto::safe_component(name),
        "unsafe source filename"
    );
    Ok((directory, name))
}

pub(crate) fn open_share_file(root: &Path, path: &[Vec<u8>]) -> Result<File> {
    let (directory, name) = share_file_location(root, path)?;
    directory.open_file(name)
}

fn share_file_status(root: &Path, path: &[Vec<u8>]) -> Result<Option<EntryMeta>> {
    let (directory, name) = share_file_location(root, path)?;
    directory.status(name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stamp {
    pub(crate) size: u64,
    dev: u64,
    ino: u64,
    mode: u32,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}

pub(crate) struct EntryMeta(unix::Stat);

impl EntryMeta {
    pub(crate) fn is_file(&self) -> bool {
        (self.0.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFREG as u32
    }

    pub(crate) fn is_dir(&self) -> bool {
        (self.0.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFDIR as u32
    }

    pub(crate) fn is_symlink(&self) -> bool {
        (self.0.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFLNK as u32
    }

    pub(crate) fn mode(&self) -> u32 {
        self.0.st_mode as u32
    }

    pub(crate) fn mtime(&self) -> i64 {
        self.0.st_mtime as i64
    }

    pub(crate) fn len(&self) -> u64 {
        self.0.st_size as u64
    }
}

pub(crate) trait MetadataLike {
    fn to_stamp(&self) -> Stamp;
}

impl MetadataLike for Metadata {
    fn to_stamp(&self) -> Stamp {
        Stamp {
            size: self.size(),
            dev: self.dev(),
            ino: self.ino(),
            mode: self.mode(),
            mtime: self.mtime(),
            mtime_ns: self.mtime_nsec(),
            ctime: self.ctime(),
            ctime_ns: self.ctime_nsec(),
        }
    }
}

impl MetadataLike for EntryMeta {
    fn to_stamp(&self) -> Stamp {
        Stamp {
            size: self.0.st_size as u64,
            dev: self.0.st_dev as u64,
            ino: self.0.st_ino as u64,
            mode: self.0.st_mode as u32,
            mtime: self.0.st_mtime as i64,
            mtime_ns: self.0.st_mtime_nsec as i64,
            ctime: self.0.st_ctime as i64,
            ctime_ns: self.0.st_ctime_nsec as i64,
        }
    }
}

pub(crate) fn stamp(status: &impl MetadataLike) -> Stamp {
    status.to_stamp()
}

impl Stamp {
    fn same_file_content(self, other: Self) -> bool {
        (
            self.dev,
            self.ino,
            self.size,
            self.mode,
            self.mtime,
            self.mtime_ns,
        ) == (
            other.dev,
            other.ino,
            other.size,
            other.mode,
            other.mtime,
            other.mtime_ns,
        )
    }

    fn value(self) -> Value {
        Value::List(
            [
                self.size as i64,
                self.dev as i64,
                self.ino as i64,
                i64::from(self.mode),
                self.mtime,
                self.mtime_ns,
                self.ctime,
                self.ctime_ns,
            ]
            .map(Value::Int)
            .to_vec(),
        )
    }

    fn parse(data: &Value) -> Result<Self> {
        let fields = data.list()?;
        ensure!(fields.len() == 8, "malformed file stamp");
        Ok(Self {
            size: fields[0].int()? as u64,
            dev: fields[1].int()? as u64,
            ino: fields[2].int()? as u64,
            mode: fields[3].int()?.try_into()?,
            mtime: fields[4].int()?,
            mtime_ns: fields[5].int()?,
            ctime: fields[6].int()?,
            ctime_ns: fields[7].int()?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Record {
    entry: Value,
    stamp: Option<Stamp>,
    attribute_stamp: Option<streams::AttributeStamp>,
    info: Option<Value>,
}

#[derive(Clone)]
struct Index {
    generation: u64,
    public: Option<VerifyingKey>,
    entries: BTreeMap<RelativePath, Record>,
    selected: BTreeSet<RelativePath>,
    excluded: BTreeSet<RelativePath>,
    migration_baselines: BTreeMap<RelativePath, Stamp>,
}

impl Index {
    fn rebase_device(&mut self, old: u64, new: u64) {
        let map_stamp = |stamp: &mut Stamp| {
            if stamp.dev == old {
                stamp.dev = new;
            }
        };
        for record in self.entries.values_mut() {
            if let Some(stamp) = &mut record.stamp {
                map_stamp(stamp);
            }
            if let Some(stamp) = &mut record.attribute_stamp {
                stamp.rebase_device(old, new);
            }
        }
        for stamp in self.migration_baselines.values_mut() {
            map_stamp(stamp);
        }
    }

    fn save(&self, file: &Path) -> Result<()> {
        let entries = self
            .entries
            .values()
            .map(|record| -> Result<_> {
                let mut row = dict([("entry", record.entry.clone())]);
                if let Some(stamp) = record.stamp {
                    row.put("stamp", stamp.value());
                }
                if let Some(stamp) = record.attribute_stamp {
                    row.put("attribute_stamp", stamp.value()?);
                }
                if let Some(info) = &record.info {
                    row.put("info", info.clone());
                }
                Ok(row)
            })
            .collect::<Result<_>>()?;
        let mut value = dict([
            ("entries", Value::List(entries)),
            (
                "selected",
                Value::List(self.selected.iter().map(path_value).collect()),
            ),
            (
                "excluded",
                Value::List(self.excluded.iter().map(path_value).collect()),
            ),
        ]);
        if let Some(public) = self.public {
            value.put("public", bytes(public.as_bytes()));
        }
        if !self.migration_baselines.is_empty() {
            let baselines = self
                .migration_baselines
                .iter()
                .map(|(path, stamp)| dict([("path", path_value(path)), ("stamp", stamp.value())]))
                .collect();
            value.put("migration_baselines", Value::List(baselines));
        }
        save(file, &encode(&value))
    }

    fn load(file: &Path, key: &ShareKey) -> Result<Self> {
        let public = key.signer.as_ref().map(|signer| signer.verifying_key());
        let data = match fs::read(file) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    generation: 0,
                    public,
                    entries: BTreeMap::new(),
                    selected: BTreeSet::new(),
                    excluded: BTreeSet::new(),
                    migration_baselines: BTreeMap::new(),
                })
            }
            Err(error) => return Err(error.into()),
        };
        let value = decode(&data)?;
        let public = value
            .get("public")
            .map(|value| {
                key.verify_public(value.bytes()?)
                    .context("invalid persisted share public key")
            })
            .transpose()?
            .or(public);
        let mut entries = BTreeMap::new();
        for row in value.field("entries")?.list()? {
            let entry = row.field("entry")?.clone();
            if !verify_persisted_entry(key, public.as_ref(), &entry)? {
                continue;
            }
            let path = entry_path(&entry, key)?;
            let previous = entries.insert(
                path,
                Record {
                    entry,
                    stamp: row.get("stamp").map(Stamp::parse).transpose()?,
                    attribute_stamp: row
                        .get("attribute_stamp")
                        .map(streams::AttributeStamp::parse)
                        .transpose()?,
                    info: row.get("info").cloned(),
                },
            );
            ensure!(previous.is_none(), "duplicate persisted path");
        }
        let read_selection = |name: &str| -> Result<BTreeSet<_>> {
            let items = value
                .get(name)
                .map(Value::list)
                .transpose()?
                .unwrap_or_default();
            items.iter().map(read_path).collect()
        };
        Ok(Self {
            generation: 0,
            public,
            entries,
            selected: read_selection("selected")?,
            excluded: read_selection("excluded")?,
            migration_baselines: value
                .get("migration_baselines")
                .map(Value::list)
                .transpose()?
                .unwrap_or_default()
                .iter()
                .map(|row| {
                    Ok((
                        read_path(row.field("path")?)?,
                        Stamp::parse(row.field("stamp")?)?,
                    ))
                })
                .collect::<Result<_>>()?,
        })
    }
}

// An advanced ACL may legitimately stop authorizing previously stored entries
// after a write grant is revoked. Never use those entries on reload, but do not
// treat them as fatal corruption of the whole daemon volume.
fn verify_persisted_entry(
    key: &ShareKey,
    public: Option<&VerifyingKey>,
    entry: &Value,
) -> Result<bool> {
    match key.verify_entry(public, entry) {
        Ok(()) => Ok(true),
        Err(_) if key.advanced.is_some() => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn entry_path(entry: &Value, key: &ShareKey) -> Result<RelativePath> {
    let main = entry.field("main")?;
    let path = read_path(main.field("path")?)?;
    let state = main.num("state")?;
    let kind = main.num("type")?;
    ensure!(
        matches!(state, 1 | 2)
            && matches!(kind, 1 | 2 | 3 | 5)
            && main.data("owner")?.len() == 20
            && entry.data("sig")?.len() == 64,
        "invalid signed manifest"
    );
    ensure!(
        main.num("time")? >= 0
            && main.number_or("otime", 0)? >= 0
            && main.number_or("mtime", 0)? >= 0
            && main.number_or("size", 0)? >= 0,
        "invalid manifest times or size"
    );
    ensure!(
        kind != 5 || path.len() >= 2,
        "extended attribute has no parent path"
    );
    if matches!(kind, 1 | 5) && main.number_or("size", 0)? != 0 {
        let count = main.num("npieces")?;
        ensure!(
            main.data("hash")?.len() == key.digest_size() && (1..=u32::MAX as i64).contains(&count),
            "invalid piece metadata"
        );
    }
    ensure!(
        (0..=main.number_or("npieces", 0)?).contains(&entry.number_or("have", 0)?),
        "invalid piece availability"
    );
    ensure!(
        !key.encrypted() || !main.data("epart")?.is_empty(),
        "encrypted manifest is missing epart"
    );
    Ok(path)
}

pub(crate) fn newer(left: &Value, right: &Value, key: &ShareKey) -> Result<bool> {
    let a = left.field("main")?;
    let b = right.field("main")?;
    let a_counter = a.number_or("otime", 0)?;
    let b_counter = b.number_or("otime", 0)?;
    if a.data("owner")? == b.data("owner")? && a_counter != 0 && b_counter != 0 {
        return Ok(a_counter > b_counter);
    }
    if a.num("time")? == b.num("time")?
        && a.data("owner")? != b.data("owner")?
        && a.num("type")? == 1
        && b.num("type")? == 1
        && a.num("state")? != b.num("state")?
        && a.get("size") == Some(&int(0))
        && b.get("size") == Some(&int(0))
        && a.get("perm") == b.get("perm")
    {
        return Ok(a.num("state")? == 2);
    }
    let rank = |value: &Value| -> Result<_> {
        Ok((
            value.num("time")?,
            value
                .get("hash")
                .and_then(|hash| hash.bytes().ok())
                .map_or(0, <[u8]>::len),
            key.hash(&encode(value)),
        ))
    };
    Ok(rank(a)? > rank(b)?)
}

#[derive(Default)]
struct Node {
    leaf: Option<Vec<u8>>,
    children: BTreeMap<Vec<u8>, Node>,
    hash: Vec<u8>,
}

impl Node {
    fn compute(&mut self, key: &ShareKey) {
        if self.children.is_empty() {
            self.hash = self
                .leaf
                .clone()
                .unwrap_or_else(|| vec![0; key.digest_size()]);
            return;
        }
        let mut child_hashes = Vec::with_capacity(self.children.len() * key.digest_size());
        for child in self.children.values_mut() {
            child.compute(key);
            child_hashes.extend(&child.hash);
        }
        let hash = key.hash(&child_hashes);
        self.hash = match &self.leaf {
            Some(leaf) => key.hash(&[&leaf[..], &hash].concat()),
            None => hash,
        };
    }
}

pub(crate) struct Tree {
    pub(crate) entries: BTreeMap<RelativePath, Value>,
    root: Node,
    digest_size: usize,
    pub(crate) partials: BTreeMap<RelativePath, Vec<bool>>,
    pub(crate) unselected: BTreeSet<RelativePath>,
    availability: OnceLock<(Vec<u8>, Vec<u8>)>,
}

impl Tree {
    pub(crate) fn new(entries: BTreeMap<RelativePath, Value>, key: &ShareKey) -> Result<Self> {
        let mut root = Node::default();
        for (path, entry) in &entries {
            let mut node = &mut root;
            for name in path {
                node = node.children.entry(name.clone()).or_default();
            }
            node.leaf = Some(key.hash(&encode(entry.field("main")?)));
        }
        root.compute(key);
        Ok(Self {
            entries,
            root,
            digest_size: key.digest_size(),
            partials: BTreeMap::new(),
            unselected: BTreeSet::new(),
            availability: OnceLock::new(),
        })
    }

    pub(crate) fn root(&self) -> &[u8] {
        &self.root.hash
    }

    pub(crate) fn subtree_hash(&self, path: &[Vec<u8>]) -> Option<&[u8]> {
        let mut node = &self.root;
        for name in path {
            node = node.children.get(name)?;
        }
        Some(&node.hash)
    }

    pub(crate) fn leaf_hash(&self, path: &[Vec<u8>]) -> Option<&[u8]> {
        let mut node = &self.root;
        for name in path {
            node = node.children.get(name)?;
        }
        node.leaf.as_deref()
    }

    pub(crate) fn remaining_children(&self, path: &[Vec<u8>], offset: usize) -> usize {
        let mut node = Some(&self.root);
        for name in path {
            node = node.and_then(|node| node.children.get(name));
        }
        node.map_or(0, |node| node.children.len().saturating_sub(offset))
    }

    pub(crate) fn node(&self, path: &[Vec<u8>], offset: usize, limit: usize) -> Value {
        let mut node = Some(&self.root);
        for name in path {
            node = node.and_then(|node| node.children.get(name));
        }
        let children: Dict = node
            .into_iter()
            .flat_map(|node| node.children.iter().skip(offset).take(limit))
            .map(|(name, child)| (name.clone(), bytes(&child.hash)))
            .collect();
        let more = node.map_or(0, |node| {
            node.children.len().saturating_sub(offset + children.len())
        });
        let file = node
            .and_then(|node| node.leaf.clone())
            .unwrap_or_else(|| vec![0; self.digest_size]);
        dict([
            ("offset", int(offset)),
            ("children", Value::Dict(children)),
            ("file", bytes(file)),
            ("more", int(more)),
        ])
    }

    pub(crate) fn entries_under<'a>(
        &'a self,
        prefix: &'a RelativePath,
    ) -> impl Iterator<Item = (&'a RelativePath, &'a Value)> {
        self.entries
            .range(prefix.clone()..)
            .take_while(move |(path, _)| path.starts_with(prefix))
    }

    pub(crate) fn availability(&self, key: &ShareKey) -> Result<(&[u8], &[u8])> {
        ensure!(
            key.digest_size() == self.digest_size,
            "tree hash algorithm mismatch"
        );
        // A Tree is a snapshot: its entries and partial bitmaps are finalized
        // before publication. Folder::tree invalidates the snapshot when its
        // index or observations change, including evictions and read-only edits.
        if let Some((digest, bits)) = self.availability.get() {
            return Ok((digest, bits));
        }
        let mut bits = Vec::with_capacity(self.entries.len());
        for (path, entry) in &self.entries {
            let main = entry.field("main")?;
            let have = entry.number_or("have", 0)?;
            let pieces = main.number_or("npieces", 0)?;
            let live = main.num("state")? == 1;
            let complete = live && have == pieces;
            // Not-selected content is advertised as unavailable even when
            // local pieces are complete, empty, or partial.
            if live && self.unselected.contains(path) {
                bits.push(8);
            } else if complete {
                bits.push(1);
            } else if have == 0 {
                bits.push(2);
            } else if let Some(partial) = self.partials.get(path).filter(|_| live && have > 0) {
                let mut bitmap = vec![0; 4 * partial.len().div_ceil(32)];
                for (index, &present) in partial.iter().enumerate() {
                    if present {
                        bitmap[index / 8] |= 1 << (index % 8);
                    }
                }
                bits.push(4);
                bits.extend(u32::try_from(have)?.to_le_bytes());
                bits.extend(&key.hash(&bitmap)[..4]);
            } else {
                bits.push(2);
            }
        }
        let digest = if bits.is_empty() {
            key.hash(b"")
        } else {
            key.hash(&[self.root(), &bits].concat())
        };
        let (digest, bits) = self.availability.get_or_init(|| (digest, bits));
        Ok((digest, bits))
    }
}

#[derive(Debug)]
pub(crate) struct RootUnavailable;

impl std::fmt::Display for RootUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Shared directory identity could not be verified; restore the original mount")
    }
}

impl std::error::Error for RootUnavailable {}

pub(crate) const NO_CLOBBER_UNSUPPORTED: &str =
    "destination volume cannot safely install a file without overwriting";

#[derive(Debug)]
struct NoClobberUnsupported(rustix::io::Errno);

impl std::fmt::Display for NoClobberUnsupported {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{NO_CLOBBER_UNSUPPORTED}: {}", self.0)
    }
}

impl std::error::Error for NoClobberUnsupported {}

fn no_clobber_unsupported(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .is_some_and(|inner| inner.is::<NoClobberUnsupported>())
    })
}

#[derive(PartialEq, Eq)]
struct TreeCacheKey {
    generation: u64,
    selective: bool,
    acl_hash: Option<[u8; 20]>,
    ignore_symlinks: bool,
    ignore_digest: Option<[u8; 20]>,
    streams_digest: Option<[u8; 20]>,
}

struct CachedTree {
    key: TreeCacheKey,
    tree: Arc<Tree>,
    ro_checked: Vec<(RelativePath, RelativePath, bool)>,
}

#[derive(PartialEq, Eq)]
pub(super) struct PlaceholderState {
    pub(super) generation: u64,
    pub(super) selective: bool,
    pub(super) placeholders: bool,
    pub(super) ignore_digest: Option<[u8; 20]>,
}

// Bound peer metadata work per index critical section and SQLite transaction.
const INDEX_IMPORT_BATCH: usize = 128;

#[derive(Clone)]
pub(crate) struct AvailabilityCheckpoint {
    root: Vec<u8>,
    pub(crate) remote: Vec<u8>,
    pub(crate) settled: Option<Vec<u8>>,
    pub(crate) advertised: bool,
}

// Availability hints are independent of the reconciliation checkpoint.
// Keep at most 8 MiB of compact summaries per folder, not signed trees.
const MAX_PEER_BITLIST: usize = 128 * 1024;

#[derive(Clone)]
pub(crate) struct PeerBitlist {
    root: Vec<u8>,
    pub(crate) hash: Vec<u8>,
    pub(crate) bits: Arc<[u8]>,
}

/// An empty-selection reader needs only one import of an announced root.
pub(crate) struct MetadataImport<'a> {
    roots: &'a Mutex<BTreeSet<Vec<u8>>>,
    root: Vec<u8>,
}

impl MetadataImport<'_> {
    pub(crate) fn root(&self) -> &[u8] {
        &self.root
    }
}

impl Drop for MetadataImport<'_> {
    fn drop(&mut self) {
        self.roots.lock().unwrap().remove(&self.root);
    }
}

pub(crate) struct Folder {
    pub(crate) root: PathBuf,
    pub(crate) key: ShareKey,
    pub(crate) active: AtomicBool,
    pub(crate) last_sync: AtomicI64,
    sync_hint: AtomicU64,
    extended_attributes: bool,
    posix_fs_acl_mode: u8,
    prefs: RwLock<Preferences>,
    cli_cache: Option<PathBuf>,
    peer: PeerId,
    index: Mutex<Index>,
    published_recovery: Mutex<Option<u64>>,
    stored: Option<StoredIndex>,
    tree_cache: Mutex<Option<CachedTree>>,
    peer_availability: Mutex<VecDeque<(PeerId, AvailabilityCheckpoint)>>,
    peer_bitlists: Mutex<VecDeque<(PeerId, PeerBitlist)>>,
    importing_metadata: Mutex<BTreeSet<Vec<u8>>>,
    placeholder_state: Mutex<Option<PlaceholderState>>,
    locked_files: Mutex<BTreeMap<RelativePath, i32>>,
    volume_override: Mutex<Option<VolumeBehavior>>,
    volume_cache: Mutex<Option<VolumeBehavior>>,
    name_conflicts: Mutex<BTreeMap<RelativePath, String>>,
    install_errors: Mutex<BTreeSet<RelativePath>>,
}

struct ApplyPlan {
    wire_path: RelativePath,
    disk_path: RelativePath,
    entry: Value,
    logical: Value,
    initial: Option<Stamp>,
    rename_from: Option<Vec<u8>>,
    conflict: Option<String>,
}

pub(crate) struct Incoming(ApplyPlan, Option<Arc<BTreeSet<RelativePath>>>);

impl Incoming {
    pub(crate) fn baseline(&self) -> Option<Stamp> {
        self.0.initial
    }
}

pub(crate) struct ImportedRecord {
    pub(crate) entry: Value,
    pub(crate) stamp: Option<Stamp>,
    pub(crate) info: Option<Value>,
}

impl Folder {
    pub(crate) fn new(
        root: PathBuf,
        key: ShareKey,
        storage: PathBuf,
        peer: PeerId,
        extended_attributes: bool,
        prefs: Preferences,
    ) -> Result<Self> {
        let index = Mutex::new(Index::load(&storage, &key)?);
        OpenDirectory::root(&root)?;
        Ok(Self {
            root,
            key,
            active: AtomicBool::new(true),
            last_sync: AtomicI64::new(0),
            sync_hint: AtomicU64::new(0),
            extended_attributes,
            prefs: RwLock::new(prefs),
            posix_fs_acl_mode: 0,
            cli_cache: Some(storage),
            peer,
            index,
            published_recovery: Mutex::new(None),
            stored: None,
            tree_cache: Mutex::new(None),
            peer_availability: Mutex::new(VecDeque::new()),
            peer_bitlists: Mutex::new(VecDeque::new()),
            importing_metadata: Mutex::new(BTreeSet::new()),
            placeholder_state: Mutex::new(None),
            locked_files: Mutex::new(BTreeMap::new()),
            volume_override: Mutex::new(None),
            volume_cache: Mutex::new(None),
            name_conflicts: Mutex::new(BTreeMap::new()),
            install_errors: Mutex::new(BTreeSet::new()),
        })
    }

    pub(crate) fn new_stored(
        root: PathBuf,
        key: ShareKey,
        peer: PeerId,
        extended_attributes: bool,
        prefs: Preferences,
        stored: StoredIndex,
    ) -> Result<Self> {
        let index = Mutex::new(stored.load(&root, &key)?);
        OpenDirectory::root(&root)?;
        Ok(Self {
            root,
            key,
            active: AtomicBool::new(true),
            last_sync: AtomicI64::new(0),
            sync_hint: AtomicU64::new(0),
            extended_attributes,
            prefs: RwLock::new(prefs),
            posix_fs_acl_mode: 0,
            cli_cache: None,
            peer,
            index,
            published_recovery: Mutex::new(None),
            stored: Some(stored),
            tree_cache: Mutex::new(None),
            peer_availability: Mutex::new(VecDeque::new()),
            peer_bitlists: Mutex::new(VecDeque::new()),
            importing_metadata: Mutex::new(BTreeSet::new()),
            placeholder_state: Mutex::new(None),
            locked_files: Mutex::new(BTreeMap::new()),
            volume_override: Mutex::new(None),
            volume_cache: Mutex::new(None),
            name_conflicts: Mutex::new(BTreeMap::new()),
            install_errors: Mutex::new(BTreeSet::new()),
        })
    }

    pub(crate) fn with_posix_acl_mode(mut self, mode: u8) -> Self {
        self.posix_fs_acl_mode = if self.key.kind == b'F' { 0 } else { mode };
        self
    }

    #[cfg(test)]
    pub(crate) fn with_volume_behavior(self, volume: VolumeBehavior) -> Self {
        *self.volume_override.lock().unwrap() = Some(volume);
        *self.volume_cache.lock().unwrap() = Some(volume);
        self
    }

    pub(crate) fn volume(&self) -> VolumeBehavior {
        if let Some(volume) = *self.volume_override.lock().unwrap() {
            return volume;
        }
        let mut cache = self.volume_cache.lock().unwrap();
        if let Some(volume) = *cache {
            return volume;
        }
        let volume = volume::detect_volume(&self.root);
        *cache = Some(volume);
        volume
    }

    /// The Windows port will select this policy when its native filesystem
    /// operations are ready. Tests can explicitly select it on a Unix volume.
    fn windows_names_enabled(&self) -> bool {
        cfg!(windows)
            || (cfg!(test)
                && self
                    .volume_override
                    .lock()
                    .unwrap()
                    .is_some_and(|v| v.windows_names))
    }

    fn restore_windows_name_conflicts(&self, index: &Index, volume: VolumeBehavior) -> Result<()> {
        if volume.windows_names {
            for record in index.entries.values() {
                let logical = self.key.logical(record.entry.field("main")?)?;
                if logical.num("state")? == 1 && logical.num("type")? != 5 {
                    let path = read_path(logical.field("path")?)?;
                    if let Some(message) = volume.unrepresentable_message(&path) {
                        self.remember_conflict(path, message);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn name_conflict_message(&self) -> Option<String> {
        self.name_conflicts.lock().unwrap().values().next().cloned()
    }

    pub(crate) fn install_error_message(&self) -> Option<&'static str> {
        (!self.install_errors.lock().unwrap().is_empty()).then_some(NO_CLOBBER_UNSUPPORTED)
    }

    fn observe_install_error(
        &self,
        path: &RelativePath,
        error: Option<&anyhow::Error>,
        completed: bool,
    ) {
        let mut failures = self.install_errors.lock().unwrap();
        if error.is_some_and(no_clobber_unsupported) {
            // Keep a bounded set of blocked paths. Successful unrelated
            // transfers and routine peer disconnects must not hide this error.
            if failures.len() >= 1000 && !failures.contains(path) {
                failures.pop_first();
            }
            failures.insert(path.clone());
        } else if completed {
            failures.remove(path);
        }
    }

    fn remember_conflict(&self, path: RelativePath, message: String) {
        self.name_conflicts.lock().unwrap().insert(path, message);
    }

    fn clear_conflict(&self, path: &RelativePath) {
        self.name_conflicts.lock().unwrap().remove(path);
    }

    fn visible_on_volume(&self, path: &[Vec<u8>]) -> bool {
        let volume = self.volume();
        path.iter()
            .all(|part| visible_name(part) && !volume.reserved_alias(part))
    }

    pub(crate) fn reset_local_observations(&self) {
        let mut index = self.index.lock().unwrap();
        for record in index.entries.values_mut() {
            record.stamp = None;
            record.attribute_stamp = None;
        }
        index.migration_baselines.clear();
        index.generation = index.generation.wrapping_add(1);
    }

    pub(crate) fn deactivate(&self) {
        // Wait for any current index write before changing the registered root.
        let _index = self.index.lock().unwrap();
        self.active.store(false, Ordering::Release);
    }

    pub(crate) fn preferences(&self) -> Preferences {
        self.prefs.read().unwrap().clone()
    }

    pub(crate) fn import_index(
        &self,
        public: VerifyingKey,
        records: Vec<ImportedRecord>,
        baselines: BTreeMap<RelativePath, Stamp>,
        selected: BTreeSet<RelativePath>,
    ) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        let mut next = index.clone();
        next.public = Some(public);
        next.selected = selected;
        next.migration_baselines = baselines;
        for record in records {
            let path = entry_path(&record.entry, &self.key)?;
            next.entries.insert(
                path,
                Record {
                    entry: record.entry,
                    info: record.info,
                    stamp: record.stamp,
                    attribute_stamp: None,
                },
            );
        }
        self.update(&mut index, next)
    }

    pub(crate) fn inspect_import_path(
        &self,
        path: &RelativePath,
    ) -> Result<Option<(EntryMeta, Option<Vec<u8>>)>> {
        let (parent, name) = match self.parent(path, false) {
            Ok(location) => location,
            Err(error) if missing_parent(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        parent
            .status(name)?
            .map(|status| -> Result<_> {
                let target = if status.is_symlink() {
                    Some(parent.read_link(name)?)
                } else {
                    None
                };
                Ok((status, target))
            })
            .transpose()
    }

    pub(crate) fn set_preferences(&self, prefs: Preferences) {
        *self.prefs.write().unwrap() = prefs;
        self.notify_sync();
    }

    pub(crate) fn notify_sync(&self) {
        self.sync_hint.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn sync_revision(&self) -> (u64, u64) {
        (
            self.index.lock().unwrap().generation,
            self.sync_hint.load(Ordering::Acquire),
        )
    }

    pub(crate) fn running(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && !self.prefs.read().unwrap().paused
            && self
                .key
                .advanced
                .as_ref()
                .is_none_or(|key| key.role() != "revoked")
    }

    pub(crate) fn credential(&self) -> Credential {
        Credential {
            password: self.key.password.clone(),
            encryption_key: self.key.encryption,
            ciphertext_only: self.key.kind == b'F',
        }
    }

    pub(crate) fn public(&self) -> Option<VerifyingKey> {
        self.index.lock().unwrap().public
    }

    pub(crate) fn remember_public(&self, remote: &[u8]) -> Result<Option<VerifyingKey>> {
        let mut index = self.index.lock().unwrap();
        if index.public.is_none() {
            if let Some(public) = self.key.verify_public(remote) {
                let mut next = index.clone();
                next.public = Some(public);
                self.update(&mut index, next)?;
            }
        }
        Ok(index.public)
    }

    fn update(&self, index: &mut Index, mut next: Index) -> Result<()> {
        ensure!(self.active.load(Ordering::Acquire), "folder is unavailable");
        if let Some(stored) = &self.stored {
            stored.save(&self.key, index, &next)?;
        } else {
            next.save(
                self.cli_cache
                    .as_deref()
                    .context("missing one-shot index path")?,
            )?;
        }
        next.generation = index.generation.wrapping_add(1);
        *index = next;
        Ok(())
    }

    pub(super) fn record_entries(
        &self,
        index: &mut Index,
        updates: Vec<(RelativePath, Record)>,
        clear_baselines: bool,
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        ensure!(self.active.load(Ordering::Acquire), "folder is unavailable");
        if let Some(stored) = &self.stored {
            let changed: Vec<(&RelativePath, &Record)> = updates
                .iter()
                .filter(|(path, record)| index.entries.get(path) != Some(record))
                .map(|(path, record)| (path, record))
                .collect();
            if !changed.is_empty() {
                stored.save_delta(&self.key, &changed, index.public, None)?;
            }
            for (path, record) in updates {
                if clear_baselines {
                    index.migration_baselines.remove(&path);
                }
                index.entries.insert(path, record);
            }
            index.generation = index.generation.wrapping_add(1);
            Ok(())
        } else {
            let mut next = index.clone();
            for (path, record) in updates {
                if clear_baselines {
                    next.migration_baselines.remove(&path);
                }
                next.entries.insert(path, record);
            }
            self.update(index, next)
        }
    }

    pub(crate) fn registration_id(&self) -> Option<&str> {
        self.stored.as_ref().map(|stored| stored.id.as_str())
    }

    /// A bound root must be verified before advertising the current index.
    /// A changed runtime device is only accepted after scan atomically rebases it.
    pub(crate) fn verify_bound_root(&self) -> Result<()> {
        if let Some(stored) = &self.stored {
            let store = crate::daemon::sqlite_store::SqliteStore::open(&stored.state)?;
            let config = store.folder_config(&stored.id)?;
            if config
                .as_ref()
                .and_then(|value| value.get("service"))
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                return Ok(());
            }
            let expected = RootIdentity::from_config(config.as_ref()).context(RootUnavailable)?;
            if let Some(expected) = expected {
                let current = OpenDirectory::root(&self.root)
                    .context(RootUnavailable)?
                    .root_identity()?;
                ensure!(
                    current.pair == expected.pair && expected.accepts(current),
                    RootUnavailable
                );
            }
        }
        Ok(())
    }

    pub(crate) fn scan(&self) -> Result<()> {
        self.scan_with_attribute_query(|file, name| unix::fgetxattr_query(file, name))
    }

    /// A read-only peer poll only needs index-driven marker updates. The
    /// ordinary scan (background, watcher or explicit rescan) still performs
    /// a full repair regardless of generation for removed/colliding markers.
    pub(crate) fn scan_for_reconcile(&self) -> Result<()> {
        if self.key.can_write() {
            self.scan()
        } else if self.running() {
            if self.stored.is_some() {
                self.verify_readonly_root(&mut self.index.lock().unwrap())?;
            }
            self.refresh_markers_if_needed()
        } else {
            Ok(())
        }
    }

    fn verify_readonly_root(&self, index: &mut Index) -> Result<RootIdentity> {
        let stored = self
            .stored
            .as_ref()
            .context("missing persisted share registration")?;
        let mut store = crate::daemon::sqlite_store::SqliteStore::open(&stored.state)?;
        let root = OpenDirectory::root(&self.root).context(RootUnavailable)?;
        let mut identity = root.root_identity()?;
        let expected = RootIdentity::from_config(store.folder_config(&stored.id)?.as_ref())
            .context(RootUnavailable)?;
        ensure!(
            expected.is_none_or(|prior| prior.accepts(identity)),
            RootUnavailable
        );
        if expected.is_none() {
            let mut witness = !index
                .entries
                .values()
                .any(|record| record.stamp.is_some() || record.attribute_stamp.is_some());
            for (path, record) in &index.entries {
                let Some(stamp) = record.stamp else { continue };
                let main = record.entry.field("main")?;
                if main.num("state")? != 1 {
                    continue;
                }
                let disk = if self.key.kind == b'F' {
                    crate::decrypt::portable::wire_source(path, main)?
                } else {
                    read_path(self.key.logical(main)?.field("path")?)?
                };
                if share_file_status(&self.root, &disk)
                    .ok()
                    .flatten()
                    .is_some_and(|status| {
                        let status = status.to_stamp();
                        status.dev == identity.pair[0]
                            && status.dev == stamp.dev
                            && status.ino == stamp.ino
                    })
                {
                    witness = true;
                    break;
                }
            }
            ensure!(
                witness
                    && OpenDirectory::root(&self.root)
                        .context(RootUnavailable)?
                        .root_identity()?
                        == identity,
                RootUnavailable
            );
        }
        if expected != Some(identity)
            || (identity.marker.is_none() && stored.id.parse::<i64>().is_ok())
        {
            ensure!(
                OpenDirectory::root(&self.root)
                    .context(RootUnavailable)?
                    .root_identity()?
                    == identity,
                RootUnavailable
            );
            identity = root_identity::ensure_marker(&root, identity, &self.key.share, &stored.id)
                .context(RootUnavailable)?;
            ensure!(
                OpenDirectory::root(&self.root)
                    .context(RootUnavailable)?
                    .root_identity()?
                    == identity,
                RootUnavailable
            );
            store.bind_root_identity(&stored.id, identity)?;
            if let Some((old, new)) = expected.and_then(|prior| prior.renumbering(identity)) {
                index.rebase_device(old, new);
            }
        }
        Ok(identity)
    }

    fn publish_recovery(&self, index: &mut Index, identity: RootIdentity) -> Result<()> {
        let Some(public) = index.public.as_ref() else {
            return Ok(());
        };
        let mut previous = self.published_recovery.lock().unwrap();
        if index.entries.is_empty()
            || *previous == Some(index.generation)
            || index.entries.values().any(|record| {
                record.entry.get("main").and_then(|main| main.get("state")) == Some(&int(1))
                    && record.stamp.is_none()
                    && record.attribute_stamp.is_none()
            })
            || !self.partial_sources(index)?.is_empty()
        {
            return Ok(());
        }
        crate::decrypt::portable::publish(
            &self.root,
            &self.key,
            public,
            identity,
            index
                .entries
                .iter()
                .map(|(path, record)| (path, &record.entry, record.info.as_ref())),
        )?;
        *previous = Some(index.generation);
        Ok(())
    }

    fn scan_with_attribute_query(
        &self,
        query: impl Fn(&File, &OsStr) -> rustix::io::Result<usize>,
    ) -> Result<()> {
        if !self.running() {
            return Ok(());
        }
        let mut index = self.index.lock().unwrap();
        if !self.key.can_write() {
            let identity = if self.stored.is_some() {
                Some(self.verify_readonly_root(&mut index)?)
            } else {
                None
            };
            if self.windows_names_enabled() {
                self.restore_windows_name_conflicts(&index, self.volume())?;
            }
            if self.key.kind == b'F' {
                // Recover warnings from the signed index even when the
                // writer is unavailable after restart.
                let volume = self.volume();
                for (wire, record) in &index.entries {
                    if record.entry.field("main")?.num("state")? == 1 {
                        if let Some(message) = volume.encrypted_name_error(wire) {
                            self.remember_conflict(wire.clone(), message);
                        }
                    }
                }
                if let Some(identity) = identity {
                    if let Err(error) = self.publish_recovery(&mut index, identity) {
                        log::warn!("Could not publish portable F recovery generation: {error}");
                    }
                }
            }
            return self.reconcile_scan_markers(&index);
        }
        let root = OpenDirectory::root(&self.root).context(RootUnavailable)?;
        let identity = root.root_identity()?;
        let mut store = self
            .stored
            .as_ref()
            .map(|stored| crate::daemon::sqlite_store::SqliteStore::open(&stored.state))
            .transpose()?;
        let mut expected = match (&store, self.registration_id()) {
            (Some(store), Some(id)) => RootIdentity::from_config(store.folder_config(id)?.as_ref())
                .context(RootUnavailable)?,
            _ => None,
        };
        if expected.is_some_and(|previous| !previous.accepts(identity)) {
            return Err(RootUnavailable.into());
        }
        if let Some((old, new)) = expected.and_then(|prior| prior.renumbering(identity)) {
            ensure!(
                OpenDirectory::root(&self.root)
                    .context(RootUnavailable)?
                    .root_identity()?
                    == identity,
                RootUnavailable
            );
            if let (Some(store), Some(id)) = (&mut store, self.registration_id()) {
                store.bind_root_identity(id, identity)?;
                index.rebase_device(old, new);
                expected = Some(identity);
            }
        }
        let rules = IgnoreRules::read(&root)?;
        let streams = self.stream_rules(&root)?;
        let mut scan = Scan {
            rules: &rules,
            streams: &streams,
            folder: self,
            index: &index,
            present: BTreeSet::new(),
            present_disk: BTreeSet::new(),
            changes: BTreeMap::new(),
            root_dev: identity.pair[0],
            root_witness: false,
            volume: VolumeBehavior::default(),
            live_paths: Vec::new(),
        };
        scan.volume = self.volume();
        self.restore_windows_name_conflicts(&index, scan.volume)?;
        scan.live_paths = index
            .entries
            .values()
            .filter_map(|record| live_logical_path(self, record).ok().flatten())
            .collect();
        scan.walk(&root, &mut Vec::new())?;
        if store.is_some()
            && expected.is_none()
            && index
                .entries
                .values()
                .any(|record| record.stamp.is_some() || record.attribute_stamp.is_some())
            && !scan.root_witness
        {
            return Err(RootUnavailable.into());
        }
        for (wire, record) in &index.entries {
            if scan.present.contains(wire)
                || (record.stamp.is_none() && record.attribute_stamp.is_none())
            {
                continue;
            }
            let mut logical = self.key.logical(record.entry.field("main")?)?;
            let path = read_path(logical.field("path")?)?;
            let is_attribute = logical.num("type")? == 5;
            if rules.excludes(&path)
                || scan.volume.windows_names
                    && scan.volume.unrepresentable_path(if is_attribute {
                        &path[..path.len() - 1]
                    } else {
                        &path
                    })
                || logical.num("state")? != 1
                || self.name_conflicts.lock().unwrap().contains_key(wire)
                || self.name_conflicts.lock().unwrap().contains_key(&path)
                || (is_attribute
                    && (!streams.includes(path.last().context("attribute name is missing")?)
                        || rules.excludes(&path[..path.len() - 1])
                        || !streams::confirms_attribute_absence(&root, &path, &query)?))
            {
                continue;
            }
            if let Some(actual) = scan.actual_disk_path(&path) {
                if actual == path
                    || actual
                        .iter()
                        .zip(path.iter())
                        .all(|(left, right)| scan.volume.normalization_only(left, right))
                {
                    continue;
                }
                if equivalent_live_path(&path, &scan.live_paths, scan.volume).is_some()
                    && scan.present_disk.iter().any(|present| {
                        present != &path
                            && present.len() == path.len()
                            && present
                                .iter()
                                .zip(path.iter())
                                .all(|(left, right)| scan.volume.equivalent(left, right))
                    })
                {
                    continue;
                }
            }
            self.version(&mut logical, Some(record), now())?;
            logical.put("state", int(2));
            scan.changes.insert(
                wire.clone(),
                Record {
                    entry: self.key.sign(logical)?,
                    stamp: None,
                    attribute_stamp: None,
                    info: None,
                },
            );
        }
        if OpenDirectory::root(&self.root)
            .context(RootUnavailable)?
            .root_identity()?
            != identity
        {
            return Err(RootUnavailable.into());
        }
        if expected != Some(identity)
            || (identity.marker.is_none()
                && self
                    .registration_id()
                    .is_some_and(|id| id.parse::<i64>().is_ok()))
        {
            if let (Some(mut store), Some(id)) = (store, self.registration_id()) {
                let bound = root_identity::ensure_marker(&root, identity, &self.key.share, id)
                    .context(RootUnavailable)?;
                ensure!(
                    OpenDirectory::root(&self.root)
                        .context(RootUnavailable)?
                        .root_identity()?
                        == bound,
                    RootUnavailable
                );
                store.bind_root_identity(id, bound)?;
            }
        }
        if !scan.changes.is_empty() {
            let changes: Vec<_> = scan.changes.into_iter().collect();
            self.record_entries(&mut index, changes, false)?;
        }
        self.reconcile_scan_markers(&index)
    }

    fn version(&self, main: &mut Value, previous: Option<&Record>, initial: i64) -> Result<()> {
        let old = previous
            .map(|record| record.entry.field("main"))
            .transpose()?;
        let time = old.map_or(Ok(initial.max(1)), |entry| {
            Ok::<_, anyhow::Error>(
                now().max(
                    entry
                        .num("time")?
                        .checked_add(1)
                        .context("manifest time overflow")?,
                ),
            )
        })?;
        let counter = match old {
            Some(entry) if entry.data("owner")? == self.peer => entry
                .number_or("otime", 0)?
                .checked_add(1)
                .context("manifest sequence overflow")?,
            _ => 1,
        };
        main.put("owner", bytes(self.peer));
        let since = self
            .key
            .advanced
            .as_ref()
            .and_then(|key| key.write_since())
            .unwrap_or_default();
        main.put("time", Value::Int(time.max(since)));
        main.put("otime", Value::Int(counter));
        Ok(())
    }

    fn stream_rules(&self, root: &OpenDirectory) -> Result<StreamRules> {
        if self.extended_attributes && self.key.kind != b'F' {
            StreamRules::read(root)
        } else {
            Ok(StreamRules::default())
        }
    }

    pub(crate) fn metadata_only_reader(&self) -> bool {
        self.key.kind == b'B'
            && self.preferences().selective
            && self.index.lock().unwrap().selected.is_empty()
    }

    pub(crate) fn try_metadata_import(&self, root: &[u8]) -> Option<MetadataImport<'_>> {
        let mut roots = self.importing_metadata.lock().unwrap();
        // Distinct roots never wait on an unrelated peer. This state is
        // bounded by the number of concurrently admitted peer sessions.
        roots.insert(root.to_vec()).then(|| MetadataImport {
            roots: &self.importing_metadata,
            root: root.to_vec(),
        })
    }

    pub(crate) fn peer_bitlist(&self, peer: PeerId, root: &[u8]) -> Option<PeerBitlist> {
        let mut cache = self.peer_bitlists.lock().unwrap();
        let i = cache.iter().position(|(id, _)| *id == peer)?;
        if cache[i].1.root == root {
            Some(cache[i].1.clone())
        } else {
            cache.remove(i);
            None
        }
    }

    // Call only with a digest-checked, completely decoded summary for this root.
    pub(crate) fn remember_peer_bitlist(
        &self,
        peer: PeerId,
        root: &[u8],
        hash: &[u8],
        bits: Arc<[u8]>,
    ) {
        let mut cache = self.peer_bitlists.lock().unwrap();
        cache.retain(|(id, _)| *id != peer);
        if bits.len() > MAX_PEER_BITLIST {
            return;
        }
        if cache.len() == 64 {
            cache.pop_front();
        }
        cache.push_back((
            peer,
            PeerBitlist {
                root: root.to_vec(),
                hash: hash.to_vec(),
                bits,
            },
        ));
    }

    pub(crate) fn availability_checkpoint(
        &self,
        peer: PeerId,
        root: &[u8],
    ) -> Option<AvailabilityCheckpoint> {
        let mut cache = self.peer_availability.lock().unwrap();
        let i = cache.iter().position(|(id, _)| *id == peer)?;
        if cache[i].1.root == root {
            Some(cache[i].1.clone())
        } else {
            cache.remove(i);
            None
        }
    }

    pub(crate) fn remember_availability(
        &self,
        peer: PeerId,
        root: Vec<u8>,
        remote: Vec<u8>,
        settled: Option<Vec<u8>>,
        advertised: bool,
    ) {
        let mut cache = self.peer_availability.lock().unwrap();
        cache.retain(|(id, _)| *id != peer);
        if cache.len() == 64 {
            cache.pop_front();
        }
        cache.push_back((
            peer,
            AvailabilityCheckpoint {
                root,
                remote,
                settled,
                advertised,
            },
        ));
    }

    /// A same-root checkpoint cannot hide a newly selected or missing file.
    pub(crate) fn selective_idle(&self, tree: &Tree) -> Result<bool> {
        let index = self.index.lock().unwrap();
        if !self.preferences().selective {
            return Ok(false);
        }
        if index.selected.is_empty() {
            return Ok(true);
        }
        // Plain wire paths are the logical byte paths. Every wanted path
        // must descend from a selected prefix; limit the search to their
        // ordered map ranges. Keep the existing logical scan for encrypted
        // paths, rather than depending on canonical re-encryption of remote
        // path names.
        let candidates: Box<dyn Iterator<Item = (&RelativePath, &Value)>> =
            if self.key.encryption.is_none() {
                let mut covered: Option<&RelativePath> = None;
                Box::new(
                    index
                        .selected
                        .iter()
                        .filter(move |prefix| {
                            let prefix = *prefix;
                            if covered.is_some_and(|prior| prefix.starts_with(prior)) {
                                return false;
                            }
                            covered = Some(prefix);
                            true
                        })
                        .flat_map(|prefix| tree.entries_under(prefix)),
                )
            } else {
                Box::new(tree.entries.iter())
            };
        for (path, entry) in candidates {
            let main = entry.field("main")?;
            if main.num("state")? != 1 {
                continue;
            }
            let logical = self.key.logical(main)?;
            let disk_path = read_path(logical.field("path")?)?;
            if !self.wanted(&index, &disk_path) {
                continue;
            }
            let kind = logical.num("type")?;
            if matches!(kind, 1 | 5)
                && entry.number_or("have", 0)? < main.number_or("npieces", 0)?
            {
                return Ok(false);
            }
            if kind == 5 {
                // Tree construction already checks local attribute availability.
                continue;
            }
            let Some(record) = index.entries.get(path).filter(|item| item.stamp.is_some()) else {
                return Ok(false);
            };
            let (parent, name) = match self.parent(&disk_path, false) {
                Ok(value) => value,
                Err(error) if missing_parent(&error) => return Ok(false),
                Err(error) => return Err(error),
            };
            let Some(status) = parent.status(name)? else {
                return Ok(false);
            };
            if !self.matches_observation(record, &parent, name, &status)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn tree(&self) -> Result<Arc<Tree>> {
        let index = self.index.lock().unwrap();
        let dir = OpenDirectory::root(&self.root)?;
        let preferences = self.preferences();
        let ignore_symlinks = preferences.ignore_symlinks;
        let ignore_digest = if self.key.kind == b'F' {
            None
        } else {
            sync_file_digest(&dir, b"IgnoreList")?
        };
        let streams_digest = if self.extended_attributes && self.key.kind != b'F' {
            sync_file_digest(&dir, b"StreamsList")?
        } else {
            None
        };
        let partial_sources = self.partial_sources(&index)?;
        let had_partials = !partial_sources.is_empty();
        let key = TreeCacheKey {
            generation: index.generation,
            selective: preferences.selective,
            acl_hash: self.key.advanced.as_ref().map(|key| key.hash()),
            ignore_symlinks,
            ignore_digest,
            streams_digest,
        };
        if !had_partials {
            let cache = self.tree_cache.lock().unwrap();
            if let Some(cached) = cache.as_ref().filter(|cached| cached.key == key) {
                let ro_valid = cached.ro_checked.iter().all(|(wire, disk, was_actual)| {
                    let actual = index
                        .entries
                        .get(wire)
                        .and_then(|item| {
                            self.parent(disk, false)
                                .and_then(|(parent, name)| {
                                    parent.status(name)?.as_ref().map_or(Ok(false), |status| {
                                        self.matches_observation(item, &parent, name, status)
                                    })
                                })
                                .ok()
                        })
                        .unwrap_or(false);
                    actual == *was_actual
                });
                if ro_valid {
                    return Ok(Arc::clone(&cached.tree));
                }
            }
        }
        let rules = if self.key.kind == b'F' {
            IgnoreRules::default()
        } else {
            IgnoreRules::read(&dir)?
        };
        let streams = self.stream_rules(&dir)?;
        let mut entries = BTreeMap::new();
        let mut unselected = BTreeSet::new();
        let mut ro_checked = Vec::new();
        let mut has_live_attributes = false;
        for (path, item) in &index.entries {
            if self
                .key
                .advanced
                .as_ref()
                .is_some_and(|key| key.verify(&item.entry).is_err())
            {
                continue;
            }
            let logical = self.key.logical(item.entry.field("main")?)?;
            if logical.num("type")? == 3 && ignore_symlinks {
                continue;
            }
            let disk_path = read_path(logical.field("path")?)?;
            let ciphertext_stream = logical.num("type")? == 5 && self.key.kind == b'F';
            let is_attribute = logical.num("type")? == 5 && !ciphertext_stream;
            let observed_path = if ciphertext_stream {
                crate::crypto::ciphertext_stream_path(path)
            } else {
                disk_path.clone()
            };
            if !rules.excludes(&disk_path)
                && (!is_attribute
                    || streams.includes(disk_path.last().context("attribute name is missing")?))
            {
                let mut entry = item.entry.clone();
                if is_attribute && entry.number_or("have", 0)? > 0 {
                    has_live_attributes = true;
                    if self.attribute_upload(&disk_path, item).is_err() {
                        entry.put("have", int(0));
                    }
                } else if item.stamp.is_none() && entry.number_or("have", 0)? > 0 {
                    // Signed history survives eviction and remount, local pieces do not.
                    entry.put("have", int(0));
                } else if !self.key.can_write() && entry.number_or("have", 0)? > 0 {
                    let actual = self
                        .parent(&observed_path, false)
                        .and_then(|(parent, name)| {
                            parent.status(name)?.as_ref().map_or(Ok(false), |status| {
                                self.matches_observation(item, &parent, name, status)
                            })
                        })
                        .unwrap_or(false);
                    ro_checked.push((path.clone(), observed_path, actual));
                    if !actual {
                        entry.put("have", int(0));
                    }
                }
                if logical.num("state")? == 1
                    && matches!(logical.num("type")?, 1 | 5)
                    && !Self::wanted_with_selection(&index, &disk_path, preferences.selective)
                {
                    unselected.insert(path.clone());
                }
                entries.insert(path.clone(), entry);
            }
        }
        let mut partials = BTreeMap::new();
        for (path, mut source) in partial_sources {
            let logical = self.key.logical(source.entry.field("main")?)?;
            let disk_path = read_path(logical.field("path")?)?;
            if rules.excludes(&disk_path) || !source.have.iter().any(|present| *present) {
                continue;
            }
            if let Some(previous) = entries.get(&path) {
                if !newer(&source.entry, previous, &self.key)? {
                    continue;
                }
            }
            if Self::wanted_with_selection(&index, &disk_path, preferences.selective) {
                unselected.remove(&path);
                partials.insert(path.clone(), source.have);
            } else {
                unselected.insert(path.clone());
                source.entry.put("have", int(0));
            }
            entries.insert(path, source.entry);
        }
        let cacheable = !had_partials && !has_live_attributes;
        let mut tree = Tree::new(entries, &self.key)?;
        tree.partials = partials;
        tree.unselected = unselected;
        let tree = Arc::new(tree);
        *self.tree_cache.lock().unwrap() = cacheable.then(|| CachedTree {
            key,
            tree: Arc::clone(&tree),
            ro_checked,
        });
        Ok(tree)
    }

    pub(crate) fn upload(&self, path: &RelativePath, signature: &[u8]) -> Result<Upload> {
        let index = self.index.lock().unwrap();
        ensure!(self.active.load(Ordering::Acquire), "folder is unavailable");
        self.verify_bound_root()?;
        let Some(record) = index
            .entries
            .get(path)
            .filter(|record| record.entry.data("sig").ok() == Some(signature))
        else {
            let (_, source) = self
                .partial_sources(&index)?
                .into_iter()
                .find(|(candidate, source)| {
                    candidate == path && source.entry.data("sig").ok() == Some(signature)
                })
                .context("requested file version is unavailable")?;
            let logical = self.key.logical(source.entry.field("main")?)?;
            let disk_path = read_path(logical.field("path")?)?;
            ensure!(
                self.wanted(&index, &disk_path),
                "requested file version is unavailable"
            );
            return Upload::partial(
                source.stage,
                source.marker,
                source.have,
                source.info,
                &source.entry,
                &self.key,
            );
        };
        let logical = self.key.logical(record.entry.field("main")?)?;
        let path = read_path(logical.field("path")?)?;
        let path = if logical.num("type")? == 5 {
            if self.key.kind != b'F' {
                return self.attribute_upload(&path, record);
            }
            crate::crypto::ciphertext_stream_path(&path)
        } else {
            path
        };
        let expected = record.stamp.context("file version is unavailable")?;
        let (parent, name) = self.parent(&path, false)?;
        let file = parent.open_file(name)?;
        ensure!(
            stamp(&file.metadata()?) == expected,
            "file changed before upload"
        );
        Upload::new(
            file,
            expected,
            record.info.clone().context("missing piece metadata")?,
            &record.entry,
            &self.key,
        )
    }

    fn parent<'a>(
        &self,
        path: &'a RelativePath,
        create: bool,
    ) -> Result<(OpenDirectory, &'a [u8])> {
        if self.windows_names_enabled() {
            if let Some(message) = self.volume().unrepresentable_message(path) {
                bail!("{message}");
            }
        }
        let mut root = OpenDirectory::root(&self.root)?;
        let (name, parents) = path.split_last().context("missing file path")?;
        for part in parents {
            root = root.child(part, create)?;
        }
        Ok((root, name))
    }

    fn matches_observation(
        &self,
        record: &Record,
        parent: &OpenDirectory,
        name: &[u8],
        status: &EntryMeta,
    ) -> Result<bool> {
        let Some(prior) = record.stamp else {
            return Ok(false);
        };
        let current = stamp(status);
        if status.is_symlink() {
            if (prior.dev, prior.ino) != (current.dev, current.ino) {
                return Ok(false);
            }
            let logical = self.key.logical(record.entry.field("main")?)?;
            if logical.num("type")? != 3 {
                return Ok(false);
            }
            return Ok(parent.read_link(name)? == logical.data("link")?);
        }
        if status.is_dir() {
            if (prior.dev, prior.ino, prior.mode) != (current.dev, current.ino, current.mode) {
                return Ok(false);
            }
            // Child writes change directory times. Compare our own signed IDs
            // to detect chown without treating a peer's IDs as local ones.
            if self.posix_fs_acl_mode != 0 {
                let logical = self.key.logical(record.entry.field("main")?)?;
                if logical.data("owner")? == self.peer {
                    if let Ok(Some(owner)) = posix_acl::resolve(&logical, 1) {
                        return Ok(owner.matches(status));
                    }
                }
            }
            return Ok(true);
        }
        Ok(prior == current)
    }

    fn plan_with_rules(
        &self,
        entry: &Value,
        index: &Index,
        preloaded_rules: Option<&IgnoreRules>,
        remote_live: Option<&BTreeSet<RelativePath>>,
    ) -> Result<Option<ApplyPlan>> {
        if let Some(advanced) = &self.key.advanced {
            advanced.verify(entry)?;
        }
        let main = entry.field("main")?;
        let wire_path = entry_path(entry, &self.key)?;
        let logical = self.key.logical(main)?;
        let disk_path = read_path(logical.field("path")?)?;
        let volume = self.volume();
        let length_error = if self.key.kind == b'F' {
            volume.encrypted_name_error(&disk_path)
        } else {
            None
        };
        let name_error = length_error.or_else(|| volume.unrepresentable_message(&disk_path));
        let unrepresentable = name_error.is_some();
        if !self.running()
            || !self.visible_on_volume(&disk_path)
            || logical.num("type")? == 5
            || (logical.num("type")? == 3 && self.preferences().ignore_symlinks)
            || (!unrepresentable
                && logical.num("type")? == 3
                && logical.num("state")? == 1
                && !safe_share_symlink(&self.root, &disk_path, logical.data("link")?)?)
        {
            return Ok(None);
        }
        let owned_rules;
        let rules = match preloaded_rules {
            Some(rules) => rules,
            None => {
                let root = OpenDirectory::root(&self.root)?;
                owned_rules = if self.key.kind == b'F' {
                    IgnoreRules::default()
                } else {
                    IgnoreRules::read(&root)?
                };
                &owned_rules
            }
        };
        if rules.excludes(&disk_path) {
            return Ok(None);
        }
        let previous = index.entries.get(&wire_path);
        let read_only = !self.key.can_write();
        let conflict_recorded = self.name_conflicts.lock().unwrap().contains_key(&disk_path);
        let can_restore = if let Some(previous) = previous {
            !conflict_recorded
                && (read_only || previous.stamp.is_none())
                && logical.num("state")? == 1
                && self.wanted(index, &disk_path)
                && entry.data("sig")? == previous.entry.data("sig")?
        } else {
            false
        };
        if let Some(previous) = previous {
            if !can_restore && !newer(entry, &previous.entry, &self.key)? {
                return Ok(None);
            }
        }
        if unrepresentable {
            let conflict = if logical.num("state")? == 1 {
                name_error
            } else {
                None
            };
            return Ok(Some(ApplyPlan {
                wire_path,
                disk_path,
                entry: entry.clone(),
                logical,
                initial: None,
                rename_from: None,
                conflict,
            }));
        }
        self.remove_owned_marker(&disk_path)?;
        let mut rename_from = None;
        let mut rename_existing = None;
        let mut conflict = None;
        let lookup_name = disk_path.last().cloned();
        let parent_dir = volume::parent_directory(&self.root, &disk_path);
        let actual = lookup_name
            .as_ref()
            .and_then(|name| volume::actual_name(&parent_dir, name, volume));
        if let (Some(actual_name), Some(wanted)) = (actual.as_ref(), lookup_name.as_ref()) {
            if actual_name != wanted {
                let mut existing = disk_path.clone();
                *existing.last_mut().unwrap() = actual_name.clone();
                let local_existing_live = index.entries.values().any(|record| {
                    live_logical_path(self, record)
                        .ok()
                        .flatten()
                        .is_some_and(|path| path == existing)
                });
                let remote_existing_live = {
                    remote_live.is_none_or(|live| {
                        live.iter().any(|path| {
                            path != &disk_path
                                && (path == &existing
                                    || path.len() == existing.len()
                                        && path
                                            .iter()
                                            .zip(existing.iter())
                                            .all(|(left, right)| volume.equivalent(left, right)))
                        })
                    })
                };
                if logical.num("state")? == 1 && local_existing_live && remote_live.is_none() {
                    // A completed local partial has no offering peer's live
                    // names. Wait for reconciliation rather than permanently
                    // recording a conflict from missing evidence.
                    return Ok(None);
                }
                if logical.num("state")? == 1 && local_existing_live && remote_existing_live {
                    conflict = Some(volume::conflict_message(&disk_path, &existing));
                } else if logical.num("state")? == 1
                    && !volume.normalization_only(actual_name, wanted)
                {
                    rename_from = Some(actual_name.clone());
                    rename_existing = Some(existing);
                }
            }
        }
        let expected_record = rename_existing
            .as_ref()
            .and_then(|existing| index.entries.get(&self.key.wire_path(existing)))
            .or(previous);
        let (status, previous_matches) = match self.parent(&disk_path, false) {
            Ok((parent, name)) => {
                let status_name = actual.as_deref().unwrap_or(name);
                let status = if conflict.is_some() {
                    None
                } else {
                    parent.status(status_name)?
                };
                let matches = match (expected_record, status.as_ref()) {
                    (Some(record), Some(status)) => {
                        self.matches_observation(record, &parent, status_name, status)?
                    }
                    _ => false,
                };
                (status, matches)
            }
            Err(error) if missing_parent(&error) => (None, false),
            Err(error) => return Err(error),
        };
        let initial = status.as_ref().map(stamp);
        let baseline = index.migration_baselines.get(&wire_path).copied();
        if baseline.is_some() && baseline != initial {
            return Ok(None);
        }
        if let Some(previous) = previous {
            let restore = can_restore && initial.is_none();
            if !restore && !newer(entry, &previous.entry, &self.key)? {
                return Ok(None);
            }
        }
        let matches_expected = if expected_record.and_then(|record| record.stamp).is_some() {
            previous_matches
        } else {
            initial == baseline
        };
        if conflict.is_none()
            && (!read_only || initial.is_some() && !self.preferences().overwrite)
            && !matches_expected
            && !status.as_ref().is_some_and(EntryMeta::is_dir)
        {
            return Ok(None);
        }
        Ok(Some(ApplyPlan {
            wire_path,
            disk_path,
            entry: entry.clone(),
            logical,
            initial,
            rename_from,
            conflict,
        }))
    }

    pub(crate) fn accept_acl(&self, entries: &[Value], hash: Option<&[u8]>) -> Result<()> {
        let _index = self.index.lock().unwrap();
        self.key
            .advanced
            .as_ref()
            .context("not an advanced share")?
            .accept(entries, hash)
    }

    pub(crate) fn update_advanced_member(
        &self,
        user: [u8; 32],
        role: &str,
        identity: Option<&Value>,
    ) -> Result<Option<Vec<u8>>> {
        let index = self.index.lock().unwrap();
        let signed = index
            .entries
            .values()
            .filter_map(|record| {
                let author = record.entry.field("main").ok()?.data("user").ok()?;
                (user == author)
                    .then(|| record.entry.get("sig").cloned())
                    .flatten()
            })
            .collect();
        self.key
            .advanced
            .as_ref()
            .context("not an advanced share")?
            .update_member(self.peer, user, role, identity, signed)
    }

    pub(crate) fn has_observation(&self, path: &RelativePath) -> bool {
        self.index
            .lock()
            .unwrap()
            .entries
            .get(path)
            .is_some_and(|item| item.stamp.is_some())
    }

    pub(crate) fn materialized(&self, path: &RelativePath, signature: &[u8]) -> Result<bool> {
        let index = self.index.lock().unwrap();
        let Some(record) = index.entries.get(path) else {
            return Ok(false);
        };
        if record.entry.data("sig")? != signature {
            return Ok(false);
        }
        let disk = read_path(
            self.key
                .logical(record.entry.field("main")?)?
                .field("path")?,
        )?;
        if self.windows_names_enabled() && self.volume().unrepresentable_path(&disk)
            || self.key.kind == b'F' && self.volume().encrypted_name_error(&disk).is_some()
        {
            return Ok(false);
        }
        let (parent, name) = self.parent(&disk, false)?;
        parent.status(name)?.as_ref().map_or(Ok(false), |status| {
            self.matches_observation(record, &parent, name, status)
        })
    }

    pub(crate) fn begin(&self, entry: &Value) -> Result<Option<Incoming>> {
        self.begin_with_remote_live(entry, None)
    }

    pub(crate) fn begin_with_remote_live(
        &self,
        entry: &Value,
        remote_live: Option<Arc<BTreeSet<RelativePath>>>,
    ) -> Result<Option<Incoming>> {
        let mut index = self.index.lock().unwrap();
        let Some(plan) = self.plan_with_rules(entry, &index, None, remote_live.as_deref())? else {
            return Ok(None);
        };
        if let Some(message) = plan.conflict.clone() {
            self.remember_conflict(plan.disk_path.clone(), message);
            self.record(&mut index, plan, None, None)?;
            return Ok(None);
        }
        // Keep the exact offering peer's immutable snapshot through download
        // and commit; neither a background scan nor other peer can replace it.
        Ok(Some(Incoming(plan, remote_live)))
    }

    pub(crate) fn locked_files(&self, limit: usize) -> Vec<(RelativePath, i32)> {
        self.locked_files
            .lock()
            .unwrap()
            .iter()
            .take(limit)
            .map(|(path, errno)| (path.clone(), *errno))
            .collect()
    }

    fn observe_lock(&self, path: RelativePath, error: Option<&anyhow::Error>, completed: bool) {
        let busy = error.and_then(|error| {
            error.chain().find_map(|cause| {
                let code = cause
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error)
                    .or_else(|| {
                        cause
                            .downcast_ref::<rustix::io::Errno>()
                            .map(|err| err.raw_os_error())
                    });
                code.filter(|code| matches!(*code, libc::EBUSY | libc::ETXTBSY))
            })
        });
        let mut locks = self.locked_files.lock().unwrap();
        if let Some(code) = busy {
            if locks.len() >= 1000 && !locks.contains_key(&path) {
                locks.pop_first();
            }
            locks.insert(path, code);
        } else if completed {
            locks.remove(&path);
        }
    }

    pub(crate) fn finish<G>(
        &self,
        incoming: Incoming,
        info: Value,
        cache: &Pieces,
        commit: impl FnOnce() -> Result<G>,
    ) -> Result<bool> {
        let path = incoming.0.disk_path.clone();
        let result = self.finish_inner(incoming, info, cache, commit);
        self.observe_install_error(&path, result.as_ref().err(), matches!(result, Ok(true)));
        self.observe_lock(path, result.as_ref().err(), matches!(result, Ok(true)));
        result
    }

    fn finish_inner<G>(
        &self,
        Incoming(mut plan, remote_live): Incoming,
        info: Value,
        cache: &Pieces,
        commit: impl FnOnce() -> Result<G>,
    ) -> Result<bool> {
        let (opened_parent, _) = self.parent(&plan.disk_path, true)?;
        let mut temporary = opened_parent.create_temp(".rustle-sync-")?;
        crate::transfer::assemble(
            cache,
            &plan.entry,
            &info,
            &self.key,
            temporary.as_file_mut(),
        )?;
        // The last source may only have a subset. Once assembly has verified
        // every piece, advertise our complete copy without changing signed data.
        let count = plan.entry.field("main")?.num("npieces")?;
        plan.entry.put("have", Value::Int(count));
        let owner = posix_acl::resolve(&plan.logical, self.posix_fs_acl_mode)?;
        metadata(temporary.as_file(), &plan.logical, false, owner.as_ref())?;
        temporary.as_file().sync_all()?;
        // Assembly and its fsync can be long. Serialize only the actual
        // destination/index commit with the daemon's pause policy.
        let _commit = commit()?;
        let mut index = self.index.lock().unwrap();
        self.verify_bound_root()?;
        if !self.current(&plan, &index, remote_live.as_deref())? {
            return Ok(false);
        }
        if let Some(message) = plan.conflict.clone() {
            self.remember_conflict(plan.disk_path.clone(), message);
            self.record(&mut index, plan, None, Some(info))?;
            return Ok(true);
        }
        if let Some(from) = plan.rename_from.clone() {
            let (parent, name) = self.parent(&plan.disk_path, false)?;
            unix::renameat(
                &parent.0,
                OsStr::from_bytes(&from),
                &parent.0,
                OsStr::from_bytes(name),
            )?;
        }
        let (parent, name) = self.parent(&plan.disk_path, false)?;
        let opened = stamp(&opened_parent.0.metadata()?);
        let current = stamp(&parent.0.metadata()?);
        ensure!(
            (opened.dev, opened.ino) == (current.dev, current.ino),
            "destination parent changed"
        );
        if let Some(status) = parent.status(name)? {
            self.archive_existing(&parent, &plan.disk_path, &status, "replace")?;
            if status.is_dir() {
                unix::unlinkat(&parent.0, OsStr::from_bytes(name), unix::AtFlags::REMOVEDIR)?;
            }
        }
        if plan.initial.is_some() {
            temporary.persist(&parent, name)?;
        } else {
            temporary.persist_noclobber(&parent, name)?;
        }
        let committed = parent.status(name)?.as_ref().map(stamp);
        self.record(&mut index, plan, committed, Some(info))?;
        Ok(true)
    }

    fn current(
        &self,
        plan: &ApplyPlan,
        index: &Index,
        remote_live: Option<&BTreeSet<RelativePath>>,
    ) -> Result<bool> {
        Ok(self
            .plan_with_rules(&plan.entry, index, None, remote_live)?
            .is_some_and(|current| {
                current.initial == plan.initial
                    && current.rename_from == plan.rename_from
                    && current.conflict == plan.conflict
            }))
    }

    fn record(
        &self,
        index: &mut Index,
        plan: ApplyPlan,
        stamp: Option<Stamp>,
        info: Option<Value>,
    ) -> Result<()> {
        self.record_entries(
            index,
            vec![(
                plan.wire_path,
                Record {
                    entry: plan.entry,
                    stamp,
                    attribute_stamp: None,
                    info,
                },
            )],
            true,
        )
    }

    /// Consume a prefix of already verified tombstones whose files are absent.
    /// An actual filesystem deletion, duplicate path or per-entry error stays on
    /// the ordered single-entry path. No lock spans more than one batch.
    pub(crate) fn apply_absent_tombstones<'a>(
        &self,
        entries: impl IntoIterator<Item = &'a Value>,
    ) -> Result<usize> {
        if self.stored.is_none() {
            return Ok(0);
        }
        let mut index = self.index.lock().unwrap();
        self.verify_bound_root()?;
        let mut changes = Vec::new();
        let mut paths = BTreeSet::new();
        let mut affected = Vec::new();
        let mut consumed = 0;
        let mut rules = None;
        for entry in entries.into_iter().take(INDEX_IMPORT_BATCH) {
            let logical = self.key.logical(entry.field("main")?)?;
            let path = read_path(logical.field("path")?)?;
            if logical.num("state")? != 2
                || logical.num("type")? == 5
                || path
                    .last()
                    .is_some_and(|part| part.ends_with(selective::SUFFIX))
            {
                break;
            }
            let Ok(wire) = entry_path(entry, &self.key) else {
                break;
            };
            if !paths.insert(wire) {
                break;
            }
            if rules.is_none() {
                let Ok(root) = OpenDirectory::root(&self.root) else {
                    break;
                };
                rules = if self.key.kind == b'F' {
                    Some(IgnoreRules::default())
                } else {
                    IgnoreRules::read(&root).ok()
                };
                if rules.is_none() {
                    break;
                }
            }
            match self.plan_with_rules(entry, &index, rules.as_ref(), None) {
                Ok(None) => {}
                Ok(Some(plan)) if plan.initial.is_none() => {
                    affected.push(plan.disk_path);
                    changes.push((
                        plan.wire_path,
                        Record {
                            entry: plan.entry,
                            stamp: None,
                            attribute_stamp: None,
                            info: None,
                        },
                    ));
                }
                // Let the ordinary apply path handle this entry next, but
                // persist the earlier prefix in its original order first.
                _ => break,
            }
            consumed += 1;
        }
        self.record_entries(&mut index, changes, true)?;
        for path in affected {
            // The file is absent and its signed record is now a tombstone.
            // Only its owned placeholder needs to be removed.
            self.clear_conflict(&path);
            self.remove_deleted_placeholder(&path);
            self.observe_install_error(&path, None, true);
        }
        Ok(consumed)
    }

    pub(crate) fn restore_indexed_parent_mtime(&self, child: &[Vec<u8>]) -> Result<()> {
        if child.len() < 2 || self.key.can_write() {
            return Ok(());
        }
        let path = child[..child.len() - 1].to_vec();
        let index = self.index.lock().unwrap();
        let wire = self.key.wire_path(&path);
        let Some(record) = index.entries.get(&wire) else {
            return Ok(());
        };
        let logical = self.key.logical(record.entry.field("main")?)?;
        if logical.num("type")? != 2 || logical.num("state")? != 1 {
            return Ok(());
        }
        let Some(prior) = record.stamp else {
            return Ok(());
        };
        let (parent, name) = self.parent(&path, false)?;
        let directory = parent.child(name, false)?;
        let actual = stamp(&directory.0.metadata()?);
        if (prior.dev, prior.ino) == (actual.dev, actual.ino) {
            modification_time(&directory.0, &logical)?;
        }
        Ok(())
    }

    pub(crate) fn reset_directory_time(&self, entry: &Value) -> Result<()> {
        let index = self.index.lock().unwrap();
        let wire = entry_path(entry, &self.key)?;
        let logical = self.key.logical(entry.field("main")?)?;
        if let Some(record) = index.entries.get(&wire) {
            if record.entry.data("sig")? == entry.data("sig")? {
                let path = read_path(logical.field("path")?)?;
                let (parent, name) = self.parent(&path, false)?;
                let directory = parent.child(name, false)?;
                let actual = stamp(&directory.0.metadata()?);
                if record
                    .stamp
                    .is_some_and(|prior| (prior.dev, prior.ino) == (actual.dev, actual.ino))
                {
                    modification_time(&directory.0, &logical)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn apply_without_data(&self, entry: &Value) -> Result<()> {
        self.apply_without_data_inner(entry, true, None)
    }

    pub(crate) fn apply_without_data_deferred(
        &self,
        entry: &Value,
        remote_live: &BTreeSet<RelativePath>,
    ) -> Result<()> {
        self.apply_without_data_inner(entry, false, Some(remote_live))
    }

    fn apply_without_data_inner(
        &self,
        entry: &Value,
        refresh_placeholders: bool,
        remote_live: Option<&BTreeSet<RelativePath>>,
    ) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        let Some(plan) = self.plan_with_rules(entry, &index, None, remote_live)? else {
            return Ok(());
        };
        let path = plan.disk_path.clone();
        let result = self.apply_without_data_tracked(&mut index, plan, refresh_placeholders);
        self.observe_install_error(&path, result.as_ref().err(), matches!(result, Ok(true)));
        self.observe_lock(path, result.as_ref().err(), matches!(result, Ok(true)));
        result.map(|_| ())
    }

    fn apply_without_data_tracked(
        &self,
        index: &mut Index,
        mut plan: ApplyPlan,
        refresh_placeholders: bool,
    ) -> Result<bool> {
        self.verify_bound_root()?;
        let deleted = plan.logical.num("state")? == 2;
        let kind = plan.logical.num("type")?;
        if let Some(message) = plan.conflict.clone() {
            self.remember_conflict(plan.disk_path.clone(), message);
            self.record(index, plan, None, None)?;
            return Ok(true);
        }
        if deleted
            && (self.volume().unrepresentable_path(&plan.disk_path)
                || self.key.kind == b'F'
                    && self
                        .volume()
                        .encrypted_name_error(&plan.disk_path)
                        .is_some())
        {
            self.clear_conflict(&plan.disk_path);
            self.record(index, plan, None, None)?;
            return Ok(true);
        }
        if let Some(from) = plan.rename_from.clone() {
            let (parent, name) = self.parent(&plan.disk_path, false)?;
            unix::renameat(
                &parent.0,
                OsStr::from_bytes(&from),
                &parent.0,
                OsStr::from_bytes(name),
            )?;
            if let Some(after) = parent.status(name)?.as_ref().map(stamp) {
                if plan
                    .initial
                    .is_some_and(|before| before.same_file_content(after))
                {
                    plan.initial = Some(after);
                }
            }
        } else {
            self.clear_conflict(&plan.disk_path);
        }
        let owner = if !deleted && matches!(kind, 1 | 2) {
            posix_acl::resolve(&plan.logical, self.posix_fs_acl_mode)?
        } else {
            None
        };
        let (parent, name) = match self.parent(&plan.disk_path, !deleted) {
            Ok(location) => location,
            Err(error) if deleted && missing_parent(&error) => {
                return self.record(index, plan, None, None).map(|_| true)
            }
            Err(error) => return Err(error),
        };
        let status = parent.status(name)?;
        let name_os = OsStr::from_bytes(name);
        if !deleted && kind == 3 {
            ensure!(
                status.as_ref().map(stamp) == plan.initial,
                "destination changed during symlink install"
            );
            if !safe_share_symlink(&self.root, &plan.disk_path, plan.logical.data("link")?)? {
                return Ok(false);
            }
        }
        if let Some(status) = &status {
            self.archive_existing(
                &parent,
                &plan.disk_path,
                status,
                if deleted { "delete" } else { "replace" },
            )?;
        }
        if deleted {
            let volume = self.volume();
            let parent_dir = volume::parent_directory(&self.root, &plan.disk_path);
            let actual = volume::actual_name(&parent_dir, name, volume);
            let same_spelling = actual
                .as_ref()
                .is_some_and(|actual| actual == name || volume.normalization_only(actual, name));
            if same_spelling {
                if let Some(status) = status {
                    let flags = if status.is_dir() {
                        unix::AtFlags::REMOVEDIR
                    } else {
                        unix::AtFlags::empty()
                    };
                    unix::unlinkat(
                        &parent.0,
                        OsStr::from_bytes(actual.as_ref().unwrap()),
                        flags,
                    )?;
                }
            }
        } else if kind == 2 {
            if owner.is_some() && !status.as_ref().is_some_and(EntryMeta::is_dir) {
                // Validate ownership on a private directory before replacing a local file.
                let _staging = staging::gate().enter()?;
                let staged = format!(".rustle-sync-{}.tmp", hex::encode(random::<12>()));
                ensure!(
                    parent.reserve_private_child(staged.as_bytes())?,
                    "directory staging collision"
                );
                let install = || -> Result<()> {
                    let child = parent.child(staged.as_bytes(), false)?;
                    metadata(&child.0, &plan.logical, true, owner.as_ref())?;
                    ensure!(
                        parent.status(name)?.as_ref().map(stamp) == plan.initial,
                        "destination changed"
                    );
                    let flags = if status.is_some() {
                        unix::RenameFlags::EXCHANGE
                    } else {
                        unix::RenameFlags::NOREPLACE
                    };
                    unix::renameat_with(&parent.0, &staged, &parent.0, name_os, flags)?;
                    if status.is_some() {
                        unix::unlinkat(&parent.0, &staged, unix::AtFlags::empty())?;
                    }
                    Ok(())
                };
                if let Err(error) = install() {
                    let _ = unix::unlinkat(&parent.0, &staged, unix::AtFlags::REMOVEDIR);
                    return Err(error);
                }
            } else {
                if status.as_ref().is_some_and(|status| !status.is_dir()) {
                    unix::unlinkat(&parent.0, name_os, unix::AtFlags::empty())?;
                }
                let child = parent.child(name, true)?;
                if let Some(previous) = status.as_ref().filter(|s| s.is_dir()) {
                    let opened = stamp(&child.0.metadata()?);
                    let initial = stamp(previous);
                    ensure!(
                        (initial.dev, initial.ino) == (opened.dev, opened.ino),
                        "directory changed"
                    );
                }
                metadata(&child.0, &plan.logical, true, owner.as_ref())?;
            }
        } else {
            let remove_dir = || -> Result<()> {
                if status.as_ref().is_some_and(EntryMeta::is_dir) {
                    unix::unlinkat(&parent.0, name_os, unix::AtFlags::REMOVEDIR)?;
                }
                Ok(())
            };
            if kind == 3 {
                let _staging = staging::gate().enter()?;
                remove_dir()?;
                let staged = format!(".rustle-sync-{}.tmp", hex::encode(random::<12>()));
                unix::symlinkat(
                    OsStr::from_bytes(plan.logical.data("link")?),
                    &parent.0,
                    &staged,
                )?;
                let renamed =
                    if plan.initial.is_none() || status.as_ref().is_some_and(EntryMeta::is_dir) {
                        unix::renameat_with(
                            &parent.0,
                            &staged,
                            &parent.0,
                            name_os,
                            unix::RenameFlags::NOREPLACE,
                        )
                    } else {
                        unix::renameat(&parent.0, &staged, &parent.0, name_os)
                    };
                if let Err(error) = renamed {
                    let _ = unix::unlinkat(&parent.0, &staged, unix::AtFlags::empty());
                    return Err(error.into());
                }
            } else {
                let temporary = parent.create_temp(".rustle-sync-")?;
                metadata(temporary.as_file(), &plan.logical, false, owner.as_ref())?;
                temporary.as_file().sync_all()?;
                remove_dir()?;
                if plan.initial.is_some() {
                    temporary.persist(&parent, name)?;
                } else {
                    temporary.persist_noclobber(&parent, name)?;
                }
            }
        }
        let current = if deleted {
            None
        } else {
            parent.status(name)?.as_ref().map(stamp)
        };
        self.record(index, plan, current, None)?;
        if refresh_placeholders {
            self.placeholders(index, false)?;
        }
        Ok(true)
    }
}

pub(super) fn sync_file_digest(root: &OpenDirectory, name: &[u8]) -> Result<Option<[u8; 20]>> {
    let file = match root
        .child(b".sync", false)
        .and_then(|dir| dir.open_file(name))
    {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    let mut content = Vec::new();
    file.take(65537).read_to_end(&mut content)?;
    ensure!(content.len() <= 65536, "sync rule file exceeds 64 KiB");
    Ok(Some(crate::crypto::sha1(&[&content])))
}

fn next_write_times(previous: Option<&Value>, peer: &PeerId) -> i64 {
    match previous {
        Some(entry)
            if entry.number_or("state", 0).ok() == Some(1)
                && entry.data("owner").ok() == Some(peer.as_slice()) =>
        {
            match entry.get("write_times") {
                Some(Value::Int(value)) if (1..=3).contains(value) => (value % 3) + 1,
                _ => 1,
            }
        }
        _ => 1,
    }
}

fn missing_parent(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rustix::io::Errno>()
        .is_some_and(|err| matches!(*err, rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR))
}

fn permission_denied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rustix::io::Errno>()
        .is_some_and(|err| matches!(*err, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM))
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|err| err.kind() == io::ErrorKind::PermissionDenied)
}

// A mode-2 Resilio manifest may carry more precise POSIX bits in a
// signed type-0 ACL record. Resolve ownership separately and never
// change the signed manifest or apply ambiguous/unrepresentable values.
fn posix_acl_mode(logical: &Value) -> Option<u32> {
    let mut records = logical
        .get("acl")?
        .list()
        .ok()?
        .iter()
        .filter(|record| record.get("type") == Some(&Value::Int(0)));
    let mode = records.next()?.num("perm").ok()?;
    ((0..=0o777).contains(&mode) && records.next().is_none()).then_some(mode as u32)
}

fn metadata(
    file: &File,
    logical: &Value,
    directory: bool,
    owner: Option<&posix_acl::Owner>,
) -> Result<()> {
    let legacy_mode =
        u32::try_from(logical.number_or("perm", if directory { 0o755 } else { 0o644 })?)?;
    let mode = posix_acl_mode(logical).unwrap_or(legacy_mode & 0o777);
    if let Some(owner) = owner {
        owner.apply(file)?;
    }
    file.set_permissions(Permissions::from_mode(if directory {
        mode | 0o700
    } else {
        // Keep received content readable for verification and archiving.
        mode | 0o400
    }))?;
    modification_time(file, logical)
}

fn modification_time(file: &File, logical: &Value) -> Result<()> {
    // Directory manifests can carry the modification time as the version timestamp.
    let mtime = logical.get("mtime").or_else(|| {
        if logical.get("type") == Some(&int(2)) {
            logical.get("time")
        } else {
            None
        }
    });
    if let Some(mtime) = mtime {
        let time = UNIX_EPOCH
            .checked_add(Duration::from_secs(mtime.int()?.try_into()?))
            .context("file modification time is out of range")?;
        file.set_times(FileTimes::new().set_modified(time))?;
    }
    Ok(())
}

pub(crate) struct OpenDirectory(File);

impl OpenDirectory {
    pub(crate) fn root(path: &Path) -> Result<Self> {
        Ok(Self(
            unix::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?
            .into(),
        ))
    }

    pub(crate) fn identity(&self) -> Result<[u64; 2]> {
        let metadata = self.0.metadata().context(RootUnavailable)?;
        Ok([metadata.dev(), metadata.ino()])
    }

    pub(crate) fn root_identity(&self) -> Result<RootIdentity> {
        RootIdentity::observe(&self.0).context(RootUnavailable)
    }

    pub(crate) fn sync_all(&self) -> Result<()> {
        Ok(self.0.sync_all()?)
    }

    pub(crate) fn child(&self, name: &[u8], create: bool) -> Result<Self> {
        let name = OsStr::from_bytes(name);
        if create {
            match unix::mkdirat(&self.0, name, Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(Self(
            unix::openat(
                &self.0,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?
            .into(),
        ))
    }

    pub(crate) fn reserve_private_child(&self, name: &[u8]) -> Result<bool> {
        match unix::mkdirat(
            &self.0,
            OsStr::from_bytes(name),
            Mode::from_bits_truncate(0o700),
        ) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::EXIST) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn open_file(&self, name: &[u8]) -> Result<File> {
        let file = File::from(unix::openat(
            &self.0,
            OsStr::from_bytes(name),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(file.metadata()?.is_file(), "expected a regular file");
        Ok(file)
    }

    pub(crate) fn read_dir(&self) -> Result<Vec<Vec<u8>>> {
        self.read_dir_bounded(usize::MAX)
    }

    pub(crate) fn read_dir_bounded(&self, limit: usize) -> Result<Vec<Vec<u8>>> {
        let fd = unix::openat(
            &self.0,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut names = Vec::new();
        for entry in unix::Dir::new(fd)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                ensure!(names.len() < limit, "directory inventory exceeds limit");
                names.push(name.to_vec());
            }
        }
        Ok(names)
    }

    pub(crate) fn status(&self, name: &[u8]) -> Result<Option<EntryMeta>> {
        match unix::statat(
            &self.0,
            OsStr::from_bytes(name),
            unix::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => Ok(Some(EntryMeta(stat))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) if error.raw_os_error() == libc::EILSEQ => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn read_link(&self, name: &[u8]) -> Result<Vec<u8>> {
        Ok(unix::readlinkat(&self.0, OsStr::from_bytes(name), Vec::new())?.into_bytes())
    }

    pub(crate) fn remove_file(&self, name: &[u8]) -> Result<()> {
        unix::unlinkat(&self.0, OsStr::from_bytes(name), unix::AtFlags::empty())?;
        Ok(())
    }

    pub(crate) fn create_temp(&self, prefix: &str) -> Result<DirTempFile> {
        self.create_temp_with_gate(prefix, staging::gate())
    }

    fn create_temp_with_gate(
        &self,
        prefix: &str,
        gate: &Arc<staging::StagingGate>,
    ) -> Result<DirTempFile> {
        let lease = gate.enter()?;
        let dir = self.0.try_clone()?.into();
        for _ in 0..16 {
            let name = OsString::from(format!("{prefix}{}.tmp", hex::encode(random::<12>())));
            match unix::openat(
                &self.0,
                &name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            ) {
                Ok(fd) => {
                    return Ok(DirTempFile {
                        dir,
                        name,
                        file: Some(File::from(fd)),
                        persisted: false,
                        _staging: lease,
                    });
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        anyhow::bail!("could not create temporary file in directory")
    }

    pub(crate) fn save(&self, name: &[u8], value: &[u8]) -> Result<()> {
        let mut temporary = self.create_temp(".rustle-sync-")?;
        temporary.write_all(value)?;
        temporary.as_file().sync_all()?;
        temporary.persist(self, name)?;
        self.0.sync_all()?;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct DirPersistError {
    pub(crate) file: DirTempFile,
    pub(crate) error: io::Error,
}

impl std::fmt::Display for DirPersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to persist temporary file: {}", self.error)
    }
}

impl std::error::Error for DirPersistError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Debug)]
pub(crate) struct DirTempFile {
    dir: OwnedFd,
    name: OsString,
    file: Option<File>,
    persisted: bool,
    // Dropped only after our Drop impl removes an uncommitted inode.
    _staging: staging::StagingLease,
}

/// Publish a fully prepared entry without replacing any existing name.
/// Exclusive rename works on filesystems without hard links (e.g. exFAT on
/// implementations supporting RENAME_EXCL/RENAME_NOREPLACE). Older kernels
/// or volumes may only support linkat. Never use a check-then-rename fallback.
fn rename_file_noclobber(
    source_dir: &impl std::os::fd::AsFd,
    source: &OsStr,
    target_dir: &impl std::os::fd::AsFd,
    target: &OsStr,
) -> io::Result<()> {
    use rustix::io::Errno;
    match unix::renameat_with(
        source_dir,
        source,
        target_dir,
        target,
        unix::RenameFlags::NOREPLACE,
    ) {
        Ok(()) => return Ok(()),
        Err(error)
            if [
                Errno::INVAL,
                Errno::NOTSUP,
                Errno::OPNOTSUPP,
                Errno::NOSYS,
                Errno::PERM,
            ]
            .contains(&error) => {}
        Err(error) => return Err(error.into()),
    }
    match unix::linkat(
        source_dir,
        source,
        target_dir,
        target,
        unix::AtFlags::empty(),
    ) {
        Ok(()) => {
            let _ = unix::unlinkat(source_dir, source, unix::AtFlags::empty());
            Ok(())
        }
        Err(error)
            if [
                Errno::INVAL,
                Errno::NOTSUP,
                Errno::OPNOTSUPP,
                Errno::NOSYS,
                Errno::PERM,
                Errno::MLINK,
            ]
            .contains(&error) =>
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                NoClobberUnsupported(error),
            ))
        }
        Err(error) => Err(error.into()),
    }
}

impl DirTempFile {
    pub(crate) fn as_file(&self) -> &File {
        self.file.as_ref().expect("temporary file active")
    }

    pub(crate) fn as_file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("temporary file active")
    }

    pub(crate) fn persist(mut self, target_dir: &OpenDirectory, target: &[u8]) -> Result<File> {
        unix::renameat(
            &self.dir,
            &self.name,
            &target_dir.0,
            OsStr::from_bytes(target),
        )?;
        self.persisted = true;
        Ok(self.file.take().expect("temporary file active"))
    }

    pub(crate) fn persist_noclobber(
        mut self,
        target_dir: &OpenDirectory,
        target: &[u8],
    ) -> std::result::Result<File, DirPersistError> {
        let target = OsStr::from_bytes(target);
        match rename_file_noclobber(&self.dir, &self.name, &target_dir.0, target) {
            Ok(()) => {
                self.persisted = true;
                Ok(self.file.take().expect("temporary file active"))
            }
            Err(error) => Err(DirPersistError { file: self, error }),
        }
    }
}

impl Write for DirTempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.as_file_mut().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.as_file_mut().flush()
    }
}

impl Drop for DirTempFile {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = unix::unlinkat(&self.dir, &self.name, unix::AtFlags::empty());
        }
    }
}

/// Validate present links without following their paths in the filesystem API.
pub(crate) fn safe_share_symlink(root: &Path, link: &[Vec<u8>], target: &[u8]) -> Result<bool> {
    let Some(mut wanted) = link_destination(link, target) else {
        return Ok(false);
    };
    'follow: for _ in 0..=40 {
        let mut directory = OpenDirectory::root(root)?;
        for (index, name) in wanted.iter().enumerate() {
            let current = &wanted[..=index];
            if current == link {
                return Ok(false);
            }
            let Some(status) = directory.status(name)? else {
                return Ok(true); // A dangling target is safe if its known prefix is confined.
            };
            if status.is_symlink() {
                let next = directory.read_link(name)?;
                let Some(mut next) = link_destination(current, &next) else {
                    return Ok(false);
                };
                next.extend_from_slice(&wanted[index + 1..]);
                if next.len() > 32 {
                    return Ok(false);
                }
                wanted = next;
                continue 'follow;
            }
            if !status.is_dir() {
                return Ok(true);
            }
            if index + 1 < wanted.len() {
                directory = directory.child(name, false)?;
            }
        }
        return Ok(true);
    }
    Ok(false)
}

struct Scan<'a> {
    streams: &'a StreamRules,
    rules: &'a IgnoreRules,
    folder: &'a Folder,
    index: &'a Index,
    present: BTreeSet<RelativePath>,
    present_disk: BTreeSet<RelativePath>,
    changes: BTreeMap<RelativePath, Record>,
    root_dev: u64,
    root_witness: bool,
    volume: VolumeBehavior,
    live_paths: Vec<RelativePath>,
}

impl Scan<'_> {
    fn walk(&mut self, dir: &OpenDirectory, prefix: &mut RelativePath) -> Result<()> {
        for name in dir.read_dir()? {
            if !visible_name(&name) || self.volume.reserved_alias(&name) {
                continue;
            }
            prefix.push(name.clone());
            if !self.rules.excludes(prefix)
                && !(self.volume.windows_names && self.volume.unrepresentable_path(prefix))
            {
                self.observe(dir, prefix, &name)?;
            }
            prefix.pop();
        }
        Ok(())
    }

    fn actual_disk_path(&self, path: &[Vec<u8>]) -> Option<RelativePath> {
        let mut actual = Vec::new();
        let mut directory = self.folder.root.clone();
        for part in path {
            let name = volume::actual_name(&directory, part, self.volume)?;
            directory.push(OsStr::from_bytes(&name));
            actual.push(name);
        }
        Some(actual)
    }

    fn observe(&mut self, dir: &OpenDirectory, path: &mut RelativePath, name: &[u8]) -> Result<()> {
        let Some(status) = dir.status(name)? else {
            return Ok(());
        };
        if status.is_file()
            && (selective::read_marker(dir, name).is_some()
                || (name.ends_with(b".rsls") && self.folder.preferences().legacy_placeholders))
        {
            return Ok(());
        }
        let mapped = preserve_wire_path(path, &self.live_paths, self.volume);
        let wire = self.folder.key.wire_path(&mapped);
        self.present.insert(wire.clone());
        self.present_disk.insert(mapped.clone());
        if status.is_symlink() && self.folder.preferences().ignore_symlinks {
            return Ok(());
        }
        if path.len() < 32 && status.is_dir() {
            self.walk(&dir.child(name, false)?, path)?;
        }
        if status.is_file() {
            if let Err(error) = self.attributes(dir, path, name) {
                if !permission_denied(&error) {
                    return Err(error);
                }
            }
        }
        let previous = self.index.entries.get(&wire);
        let current = stamp(&status);
        if current.dev == self.root_dev
            && previous
                .and_then(|record| record.stamp)
                .is_some_and(|prior| prior.dev == current.dev && prior.ino == current.ino)
        {
            self.root_witness = true;
        }
        if self.index.migration_baselines.get(&wire) == Some(&current) {
            return Ok(());
        }
        if let Some(record) = previous {
            if self
                .folder
                .matches_observation(record, dir, name, &status)?
            {
                return Ok(());
            }
        }
        let write_times = match previous {
            Some(record) => {
                let old = self.folder.key.logical(record.entry.field("main")?)?;
                next_write_times(Some(&old), &self.folder.peer)
            }
            None => 1,
        };
        let mut main = dict([
            ("path", path_value(&mapped)),
            ("state", int(1)),
            ("write_times", Value::Int(write_times)),
        ]);
        self.folder.version(&mut main, previous, status.mtime())?;
        let mut info = None;
        if status.is_symlink() {
            let target = dir.read_link(name)?;
            if !matches!(
                safe_share_symlink(&self.folder.root, &mapped, &target),
                Ok(true)
            ) {
                return Ok(());
            }
            main.put("type", int(3));
            main.put("link", bytes(target));
        } else if status.is_dir() || status.is_file() {
            main.put("type", int(if status.is_dir() { 2 } else { 1 }));
            main.put("perm", int((status.mode() & 0o777) as usize));
            main.put("mtime", Value::Int(status.mtime().max(0)));
            if let Some(acl) = posix_acl::publication_acl(&status, self.folder.posix_fs_acl_mode) {
                main.put("acl", Value::List(vec![acl]));
            }
            if status.is_file() {
                main.put("size", int(current.size.try_into()?));
                if current.size != 0 {
                    let value = match dir
                        .open_file(name)
                        .and_then(|file| make_info(&file, current, &self.folder.key))
                    {
                        Ok(value) => value,
                        // This path is present, not deleted. Continue with the
                        // rest of the share rather than invalidating the scan.
                        Err(error) if permission_denied(&error) => return Ok(()),
                        Err(error) => return Err(error),
                    };
                    main.put("hash", bytes(content_hash(&value, &self.folder.key)?));
                    main.put(
                        "npieces",
                        int(value.data("pieces")?.len() / self.folder.key.digest_size()),
                    );
                    info = Some(value);
                }
            }
        } else {
            return Ok(());
        }
        self.changes.insert(
            wire,
            Record {
                entry: self.folder.key.sign(main)?,
                stamp: Some(current),
                attribute_stamp: None,
                info,
            },
        );
        Ok(())
    }
}

#[derive(Default)]
struct IgnoreRules(Vec<IgnoreRule>);

struct IgnoreRule {
    patterns: RelativePath,
    anchored: bool,
    include: bool,
}

impl IgnoreRules {
    fn read(root: &OpenDirectory) -> Result<Self> {
        let file = match root
            .child(b".sync", false)
            .and_then(|dir| dir.open_file(b"IgnoreList"))
        {
            Ok(file) => file,
            Err(_) => return Ok(Self::default()),
        };
        let mut content = Vec::new();
        file.take(65537).read_to_end(&mut content)?;
        ensure!(content.len() <= 65536, "IgnoreList exceeds 64 KiB");
        let content = content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&content);
        let content = content.split(|&byte| byte == 0).next().unwrap_or_default();
        let mut rules = Vec::new();
        for line in content.split(|&byte| matches!(byte, b'\n' | b'\r')) {
            if line.starts_with(b"#") {
                continue;
            }
            let mut pattern = line.trim_ascii();
            let include = pattern.starts_with(b"!");
            if include {
                pattern = &pattern[1..];
            }
            let rooted = pattern.starts_with(b"/");
            let pattern = pattern.trim_ascii_start();
            let parts: RelativePath = pattern
                .split(|&byte| byte == b'/')
                .skip_while(|part| part.is_empty())
                .map(<[u8]>::to_vec)
                .collect();
            let count = parts
                .iter()
                .rposition(|part| !part.is_empty())
                .map_or(0, |index| index + 1);
            if count > 0 && parts[..count].iter().all(|part| !part.is_empty()) {
                rules.push(IgnoreRule {
                    patterns: parts[..count].to_vec(),
                    anchored: rooted || count > 1,
                    include,
                });
            }
        }
        rules.sort_by_key(|rule| std::cmp::Reverse((rule.patterns.len(), rule.include)));
        Ok(Self(rules))
    }

    fn excludes(&self, path: &[Vec<u8>]) -> bool {
        (1..=path.len()).any(|length| {
            self.0
                .iter()
                .find(|rule| rule.matches(&path[..length]))
                .is_some_and(|rule| !rule.include)
        })
    }
}

impl IgnoreRule {
    fn matches(&self, path: &[Vec<u8>]) -> bool {
        if !self.anchored {
            return wildcard(path.last().unwrap(), &self.patterns[0]);
        }
        let mut reachable = vec![false; path.len() + 1];
        reachable[0] = true;
        for pattern in &self.patterns {
            if pattern == b"**" {
                let Some(first) = reachable.iter().position(|&position| position) else {
                    return false;
                };
                reachable[first..].fill(true);
            } else {
                for index in (1..=path.len()).rev() {
                    reachable[index] = reachable[index - 1] && wildcard(&path[index - 1], pattern);
                }
                reachable[0] = false;
            }
        }
        reachable[path.len()]
    }
}

fn wildcard(name: &[u8], pattern: &[u8]) -> bool {
    let (mut i, mut j, mut retry, mut star) = (0, 0, 0, None);
    while i < name.len() {
        match pattern.get(j) {
            Some(b'*') => {
                star = Some(j);
                j += 1;
                retry = i;
            }
            Some(byte) if *byte == b'?' || *byte == name[i] => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some(previous) => {
                    retry += 1;
                    i = retry;
                    j = previous + 1;
                }
                None => return false,
            },
        }
    }
    pattern[j..].iter().all(|&byte| byte == b'*')
}

pub(crate) fn display_path(path: RelativePath) -> String {
    OsString::from_vec(path.join(&b'/'))
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod noclobber_tests {
    use super::*;

    #[test]
    fn graceful_shutdown_drains_uncommitted_local_staging() -> Result<()> {
        // Isolate admission state from all other tests. A real failed
        // no-clobber install retains its private temporary file inside
        // DirPersistError until the worker unwinds.
        let gate = Arc::new(staging::StagingGate::default());
        let temp = tempfile::tempdir()?;
        let root = OpenDirectory::root(temp.path())?;
        root.save(b"existing", b"local bytes")?;
        let mut staged = root.create_temp_with_gate(".rustle-sync-", &gate)?;
        staged.write_all(b"remote data")?;
        let blocked = staged.persist_noclobber(&root, b"existing").unwrap_err();
        assert_eq!(blocked.error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(root.read_dir()?.len(), 2);

        gate.close();
        assert!(root.create_temp_with_gate(".rustle-sync-", &gate).is_err());
        let (started, waiting) = std::sync::mpsc::channel();
        let (finished, done) = std::sync::mpsc::channel();
        let drain = Arc::clone(&gate);
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            drain.wait_drained();
            finished.send(()).unwrap();
        });
        waiting.recv_timeout(Duration::from_secs(2))?;
        assert_eq!(
            done.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        drop(blocked);
        done.recv_timeout(Duration::from_secs(2))?;
        worker.join().unwrap();
        assert_eq!(root.read_dir()?, vec![b"existing".to_vec()]);
        assert_eq!(fs::read(temp.path().join("existing"))?, b"local bytes");
        Ok(())
    }

    #[test]
    fn unsupported_volume_error_survives_unrelated_success() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let key = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            key,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?;
        let parent = OpenDirectory::root(&root)?;
        let temporary = parent.create_temp(".rustle-sync-")?;
        // Exercise the same error wrapper and source chain as persist_noclobber.
        let error = anyhow::Error::new(DirPersistError {
            file: temporary,
            error: io::Error::new(
                io::ErrorKind::Unsupported,
                NoClobberUnsupported(rustix::io::Errno::NOTSUP),
            ),
        });
        let blocked = vec![b"blocked".to_vec()];
        folder.observe_install_error(&blocked, Some(&error), false);
        assert_eq!(folder.install_error_message(), Some(NO_CLOBBER_UNSUPPORTED));
        folder.observe_install_error(&vec![b"unrelated".to_vec()], None, true);
        assert_eq!(folder.install_error_message(), Some(NO_CLOBBER_UNSUPPORTED));
        drop(error);
        assert!(parent.read_dir()?.is_empty());
        folder.observe_install_error(&blocked, None, true);
        assert_eq!(folder.install_error_message(), None);
        Ok(())
    }

    #[test]
    fn no_clobber_keeps_concurrent_local_file_and_cleans_temporary() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = OpenDirectory::root(directory.path())?;
        let mut temporary = parent.create_temp(".rustle-sync-")?;
        temporary.write_all(b"incoming")?;
        temporary.as_file().sync_all()?;
        fs::write(directory.path().join("target"), b"local edit")?;

        let error = temporary.persist_noclobber(&parent, b"target").unwrap_err();
        assert_eq!(error.error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(directory.path().join("target"))?, b"local edit");
        drop(error);
        assert_eq!(parent.read_dir()?, vec![b"target".to_vec()]);
        Ok(())
    }

    #[test]
    fn canceled_staging_leaves_no_final_or_temporary_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = OpenDirectory::root(directory.path())?;
        {
            let mut temporary = parent.create_temp(".rustle-sync-")?;
            temporary.write_all(b"partial")?;
            assert!(!directory.path().join("target").exists());
        }
        assert!(parent.read_dir()?.is_empty());
        Ok(())
    }

    #[test]
    fn no_clobber_publishes_complete_regular_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = OpenDirectory::root(directory.path())?;
        let mut temporary = parent.create_temp(".rustle-sync-")?;
        temporary.write_all(b"incoming")?;
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(&parent, b"target")?;
        assert_eq!(fs::read(directory.path().join("target"))?, b"incoming");
        assert_eq!(parent.read_dir()?, vec![b"target".to_vec()]);
        Ok(())
    }
}

#[cfg(test)]
mod version_order_tests {
    use super::*;

    fn empty_file(owner: u8, time: usize, state: usize) -> Value {
        dict([(
            "main",
            dict([
                ("owner", bytes([owner; 20])),
                ("time", int(time)),
                ("type", int(1)),
                ("state", int(state)),
                ("size", int(0)),
                ("perm", int(0o644)),
            ]),
        )])
    }

    #[test]
    fn zero_length_deletion_only_wins_at_equal_time_or_when_newer() -> Result<()> {
        let key = ShareKey::generate(Some(2), None)?;
        let delete = empty_file(1, 20, 2);
        let older = empty_file(2, 10, 1);
        let simultaneous = empty_file(2, 20, 1);
        let newer_file = empty_file(2, 30, 1);

        for live in [&older, &simultaneous] {
            assert!(newer(&delete, live, &key)?);
            assert!(!newer(live, &delete, &key)?);
        }
        assert!(newer(&newer_file, &delete, &key)?);
        assert!(!newer(&delete, &newer_file, &key)?);
        Ok(())
    }

    fn signed_file(key: &ShareKey, path: &[&[u8]], size: usize, have: usize) -> Result<Value> {
        let relative: RelativePath = path.iter().map(|part| part.to_vec()).collect();
        let mut main = dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(&relative)),
            ("time", int(10)),
            ("otime", int(1)),
            ("type", int(1)),
            ("state", int(1)),
            ("size", int(size)),
            ("npieces", int(usize::from(size > 0))),
            ("perm", int(0o644)),
        ]);
        if size > 0 {
            main.put("hash", bytes(vec![0; key.digest_size()]));
        }
        let mut entry = key.sign(main)?;
        entry.put("have", int(have));
        Ok(entry)
    }

    #[test]
    fn busy_file_diagnostics_bound_observations_and_clear_on_completion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let folder = Folder::new(
            root,
            ShareKey::generate(Some(2), None)?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?;
        let path = vec![b"busy".to_vec()];
        let denied: anyhow::Error = io::Error::from_raw_os_error(libc::EACCES).into();
        folder.observe_lock(path.clone(), Some(&denied), false);
        assert!(folder.locked_files(1000).is_empty());
        let busy: anyhow::Error = io::Error::from_raw_os_error(libc::EBUSY).into();
        folder.observe_lock(path.clone(), Some(&busy), false);
        assert_eq!(folder.locked_files(1000), vec![(path.clone(), libc::EBUSY)]);
        folder.observe_lock(path.clone(), None, false);
        assert_eq!(folder.locked_files(1000).len(), 1);
        folder.observe_lock(path, None, true);
        assert!(folder.locked_files(1000).is_empty());
        for n in 0..1001 {
            folder.observe_lock(vec![format!("{n:04}").into_bytes()], Some(&busy), false);
        }
        assert_eq!(folder.locked_files(1001).len(), 1000);
        assert_eq!(folder.locked_files(5).len(), 5);
        Ok(())
    }

    #[test]
    fn time_only_signed_directory_mtime_survives_child_install() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.read_key())?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_posix_acl_mode(0);
        let public = rw.signer.as_ref().unwrap().verifying_key();
        let expected = 1_700_005_000;
        let directory = root.join("nested");
        let installed_time = || fs::metadata(&directory)?.modified();
        for (name, mtime) in [
            (b"nested".as_slice(), None),
            (b"explicit".as_slice(), Some(0)),
        ] {
            let entry = signed_file(&rw, &[name], 0, 0)?;
            let mut main = entry.field("main")?.clone();
            main.put("type", int(2));
            main.put("time", int(expected));
            main.put("perm", int(0o755));
            if let Some(mtime) = mtime {
                main.put("mtime", int(mtime));
            }
            let entry = rw.sign(main)?;
            folder.key.verify_entry(Some(&public), &entry)?;
            folder.apply_without_data(&entry)?;
            assert_eq!(
                fs::metadata(root.join(OsStr::from_bytes(name)))?.modified()?,
                UNIX_EPOCH + Duration::from_secs(mtime.unwrap_or(expected) as u64),
            );
        }
        let child = signed_file(&rw, &[b"nested", b"child.txt"], 0, 0)?;
        folder.key.verify_entry(Some(&public), &child)?;
        folder.apply_without_data(&child)?;
        let signed_time = UNIX_EPOCH + Duration::from_secs(expected as u64);
        assert!(root.join("nested/child.txt").is_file());
        assert_ne!(installed_time()?, signed_time);
        folder.restore_indexed_parent_mtime(&[b"nested".to_vec(), b"child.txt".to_vec()])?;
        assert_eq!(installed_time()?, signed_time);

        // A regular file with only a version timestamp still has no mtime override.
        let file = File::open(root.join("nested/child.txt"))?;
        let before = file.metadata()?.modified()?;
        modification_time(&file, &dict([("type", int(1)), ("time", int(expected))]))?;
        assert_eq!(file.metadata()?.modified()?, before);
        Ok(())
    }

    #[test]
    fn scanned_file_versions_publish_complete_posix_acl_only_when_enabled() -> Result<()> {
        for encrypted in [false, true] {
            for mode in 0..=2 {
                let dir = tempfile::tempdir()?;
                let root = dir.path().join("share");
                fs::create_dir_all(root.join("child"))?;
                let file = root.join("file.txt");
                fs::write(&file, b"outgoing metadata")?;
                fs::set_permissions(&file, Permissions::from_mode(0o640))?;
                fs::set_permissions(root.join("child"), Permissions::from_mode(0o750))?;
                let key = ShareKey::generate(Some(if encrypted { 3 } else { 2 }), Some(encrypted))?;
                let folder = Folder::new(
                    root.clone(),
                    key,
                    dir.path().join("index"),
                    [2; 20],
                    false,
                    Preferences::default(),
                )?
                .with_posix_acl_mode(mode);
                let check = |name: &str, bits: i64, state: i64| -> Result<()> {
                    let index = folder.index.lock().unwrap();
                    let disk_path = vec![name.as_bytes().to_vec()];
                    let path = folder.key.wire_path(&disk_path);
                    let main = index.entries[&path].entry.field("main")?;
                    let logical = folder.key.logical(main)?;
                    assert_eq!(logical.num("state")?, state);
                    if encrypted {
                        assert!(main.get("acl").is_none());
                    }
                    if mode == 0 {
                        assert!(logical.get("acl").is_none());
                    } else {
                        let acl = logical.field("acl")?.list()?;
                        assert_eq!(acl.len(), 1);
                        assert_eq!(acl[0].num("type")?, 0);
                        assert_eq!(acl[0].num("perm")?, bits);
                        if state == 1 {
                            let status = fs::metadata(root.join(name))?;
                            assert_eq!(acl[0].num("uid")?, i64::from(status.uid()));
                            assert_eq!(acl[0].num("gid")?, i64::from(status.gid()));
                        }
                        assert!(!acl[0].data("un")?.is_empty() && !acl[0].data("gn")?.is_empty());
                    }
                    Ok(())
                };
                folder.scan()?;
                check("file.txt", 0o640, 1)?;
                check("child", 0o750, 1)?;
                fs::set_permissions(&file, Permissions::from_mode(0o600))?;
                folder.scan()?;
                check("file.txt", 0o600, 1)?;
                fs::remove_file(&file)?;
                folder.scan()?;
                check("file.txt", 0o600, 2)?;
            }
        }
        Ok(())
    }

    #[test]
    fn unmapped_posix_owner_cannot_replace_a_previous_version() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.read_key())?,
            dir.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_posix_acl_mode(2);
        let public = rw.signer.as_ref().unwrap().verifying_key();
        let original = signed_file(&rw, &[b"item"], 0, 0)?;
        folder.key.verify_entry(Some(&public), &original)?;
        folder.apply_without_data(&original)?;
        let path = root.join("item");
        let before = stamp(&fs::metadata(&path)?);
        let mut main = original.field("main")?.clone();
        main.put("otime", int(2));
        main.put("time", int(11));
        main.put(
            "acl",
            Value::List(vec![dict([
                ("type", int(0)),
                ("perm", int(0o600)),
                ("uid", int(0)),
                ("gid", int(0)),
                ("un", bytes(b"")),
                ("gn", bytes(b"")),
            ])]),
        );
        let replacement = rw.sign(main)?;
        folder.key.verify_entry(Some(&public), &replacement)?;
        assert!(folder.apply_without_data(&replacement).is_err());
        assert_eq!(stamp(&fs::metadata(&path)?), before);
        Ok(())
    }

    #[test]
    fn signed_posix_acl_modes_override_legacy_permissions_on_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir_all(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let ro = ShareKey::parse(&rw.read_key())?;
        let folder = Folder::new(
            root.clone(),
            ro,
            dir.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?;
        let public = rw.signer.as_ref().unwrap().verifying_key();
        for (name, kind, legacy, precise, expected) in [
            ("empty.txt", 1, 0o644, Some(0o640), 0o640),
            ("dir", 2, 0o755, Some(0o750), 0o750),
            ("zero.txt", 1, 0o644, Some(0), 0o400),
            ("legacy.txt", 1, 0o644, None, 0o644),
        ] {
            let entry = signed_file(&rw, &[name.as_bytes()], 0, 0)?;
            let mut main = entry.field("main")?.clone();
            main.put("type", int(kind));
            main.put("perm", int(legacy));
            if let Some(perm) = precise {
                main.put(
                    "acl",
                    Value::List(vec![dict([
                        ("type", int(0)),
                        ("perm", int(perm)),
                        ("uid", int(42)),
                        ("gid", int(43)),
                        ("un", bytes(b"owner")),
                        ("gn", bytes(b"group")),
                    ])]),
                );
            }
            let entry = rw.sign(main)?;
            folder.key.verify_entry(Some(&public), &entry)?;
            folder.apply_without_data(&entry)?;
            let status = fs::metadata(root.join(name))?;
            assert_eq!(status.permissions().mode() & 0o777, expected, "{name}");
        }
        // Exercise the piece-staged replacement path as well as direct
        // installs. The later modes are the only metadata changes in version 3.
        for (version, payload, perm) in [
            (2, b"received replacement".as_slice(), 0o640),
            (3, b"received replacement".as_slice(), 0o600),
        ] {
            let source = NamedTempFile::new_in(dir.path())?;
            fs::write(source.path(), payload)?;
            let info = make_info(source.as_file(), stamp(&source.as_file().metadata()?), &rw)?;
            let entry = signed_file(&rw, &[b"empty.txt"], payload.len(), 1)?;
            let mut main = entry.field("main")?.clone();
            main.put("hash", bytes(content_hash(&info, &rw)?));
            main.put("otime", int(version));
            main.put(
                "acl",
                Value::List(vec![dict([("type", int(0)), ("perm", int(perm))])]),
            );
            let entry = rw.sign(main)?;
            folder.key.verify_entry(Some(&public), &entry)?;
            let incoming = folder.begin(&entry)?.context("expected replacement")?;
            let cached = folder
                .piece_store(&entry, incoming.baseline())?
                .context("expected replacement stage")?;
            cached.metadata(&entry, &info, &folder.key)?;
            cached.put(0, payload)?;
            assert!(folder.finish(incoming, info, &cached, || Ok(()))?);
            cached.clear()?;
            let target = root.join("empty.txt");
            assert_eq!(fs::read(&target)?, payload);
            assert_eq!(
                fs::metadata(&target)?.permissions().mode() & 0o777,
                perm as u32
            );
        }
        Ok(())
    }

    #[test]
    fn paused_download_commit_keeps_previous_file_and_verified_stage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir_all(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let ro = ShareKey::parse(&rw.read_key())?;
        let folder = Folder::new(
            root.clone(),
            ro,
            dir.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?;
        let public = rw.signer.as_ref().unwrap().verifying_key();
        let target = root.join("replacement.txt");
        let old = signed_file(&rw, &[b"replacement.txt"], 0, 0)?;
        folder.key.verify_entry(Some(&public), &old)?;
        folder.apply_without_data(&old)?;
        let payload = b"verified but not yet installed";
        let source = NamedTempFile::new_in(dir.path())?;
        fs::write(source.path(), payload)?;
        let info = make_info(source.as_file(), stamp(&source.as_file().metadata()?), &rw)?;
        let entry = signed_file(&rw, &[b"replacement.txt"], payload.len(), 1)?;
        let mut main = entry.field("main")?.clone();
        main.put("hash", bytes(content_hash(&info, &rw)?));
        main.put("otime", int(2));
        let entry = rw.sign(main)?;
        folder.key.verify_entry(Some(&public), &entry)?;
        let incoming = folder.begin(&entry)?.context("expected replacement")?;
        let cached = folder
            .piece_store(&entry, incoming.baseline())?
            .context("expected stage")?;
        cached.metadata(&entry, &info, &folder.key)?;
        cached.put(0, payload)?;

        let rates = crate::rate::Rates::new(0, 0)?;
        let paused = AtomicBool::new(false);
        rates.apply_policy(&paused, true, -1, -1);
        let result = folder.finish(incoming, info.clone(), &cached, || {
            rates.download_commit(&paused)
        });
        assert!(result.is_err());
        assert!(fs::read(&target)?.is_empty());
        assert!(
            folder.begin(&entry)?.is_some(),
            "pending version was committed"
        );

        rates.apply_policy(&paused, false, -1, -1);
        let retry = folder
            .begin(&entry)?
            .context("expected uncommitted replacement")?;
        // No new cache put or transfer: the already verified piece survives pause.
        assert!(folder.finish(retry, info, &cached, || rates.download_commit(&paused))?);
        cached.clear()?;
        assert_eq!(fs::read(&target)?, payload);
        Ok(())
    }

    #[test]
    fn tree_cache_reuses_arc_and_invalidates_on_state_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir_all(&root)?;
        fs::write(root.join("hello.txt"), b"hello")?;
        let key = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            key,
            dir.path().join("index"),
            [1; 20],
            false,
            Preferences::default(),
        )?;
        folder.scan()?;

        let first = folder.tree()?;
        let second = folder.tree()?;
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.entries.len(), 1);

        let sync_dir = root.join(".sync");
        fs::create_dir_all(&sync_dir)?;
        fs::write(sync_dir.join("IgnoreList"), b"hello.txt\n")?;
        let ignored = folder.tree()?;
        assert!(!Arc::ptr_eq(&first, &ignored));
        assert!(ignored.entries.is_empty());

        // Same byte length written immediately must still invalidate the cache.
        fs::write(sync_dir.join("IgnoreList"), b"other.txt\n")?;
        let restored = folder.tree()?;
        assert!(!Arc::ptr_eq(&ignored, &restored));
        assert_eq!(restored.entries.len(), 1);

        let mut prefs = folder.preferences();
        prefs.ignore_symlinks = true;
        folder.set_preferences(prefs);
        let toggled = folder.tree()?;
        assert!(!Arc::ptr_eq(&restored, &toggled));

        fs::write(root.join("hello.txt"), b"updated content")?;
        folder.scan()?;
        let updated = folder.tree()?;
        assert!(!Arc::ptr_eq(&toggled, &updated));
        Ok(())
    }

    #[test]
    fn tree_cache_tracks_read_only_local_file_removal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir_all(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let ro = ShareKey::parse(&rw.read_key())?;
        let folder = Folder::new(
            root.clone(),
            ro,
            dir.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?;
        let entry = signed_file(&rw, &[b"note.txt"], 5, 1)?;
        let note = root.join("note.txt");
        fs::write(&note, b"hello")?;
        let observed = stamp(&fs::metadata(&note)?);
        {
            let mut index = folder.index.lock().unwrap();
            folder.record_entries(
                &mut index,
                vec![(
                    vec![b"note.txt".to_vec()],
                    Record {
                        entry,
                        stamp: Some(observed),
                        attribute_stamp: None,
                        info: None,
                    },
                )],
                false,
            )?;
        }

        let present = folder.tree()?;
        let cached = folder.tree()?;
        assert!(Arc::ptr_eq(&present, &cached));
        let have = present
            .entries
            .values()
            .next()
            .unwrap()
            .number_or("have", 0)?;
        assert_eq!(have, 1);

        fs::remove_file(&note)?;
        let missing = folder.tree()?;
        assert!(!Arc::ptr_eq(&present, &missing));
        let have = missing
            .entries
            .values()
            .next()
            .unwrap()
            .number_or("have", 0)?;
        assert_eq!(have, 0);
        let missing_cached = folder.tree()?;
        assert!(Arc::ptr_eq(&missing, &missing_cached));
        Ok(())
    }

    #[test]
    fn selective_idle_uses_cached_availability_and_selected_ranges() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let owner = ShareKey::generate(Some(2), None)?;
        let reader = ShareKey::parse(&owner.read_key())?;
        let folder = Folder::new(
            root,
            reader,
            temp.path().join("index"),
            [3; 20],
            false,
            Preferences {
                selective: true,
                ..Default::default()
            },
        )?;
        // Model the reported idle workload: many tombstones outside the
        // selected subtree. Tree availability hashes exactly the same bytes.
        let mut entries = BTreeMap::new();
        for n in 0..20_000 {
            let path = vec![format!("old-{n:05}").into_bytes()];
            let entry = dict([("main", dict([("state", int(2))]))]);
            entries.insert(path, entry);
        }
        let live = vec![b"selected".to_vec(), b"missing".to_vec()];
        entries.insert(
            live.clone(),
            dict([(
                "main",
                dict([
                    ("state", int(1)),
                    ("type", int(1)),
                    ("path", path_value(&live)),
                    ("npieces", int(1)),
                ]),
            )]),
        );
        let tree = Tree::new(entries, &owner)?;
        let (hash, bits) = tree.availability(&owner)?;
        assert_eq!(bits, vec![2; 20_001]);
        assert_eq!(hash, owner.hash(&[tree.root(), bits].concat()));
        let (repeat_hash, repeat_bits) = tree.availability(&owner)?;
        assert!(std::ptr::eq(hash, repeat_hash));
        assert!(std::ptr::eq(bits, repeat_bits));
        let selected = vec![b"selected".to_vec()];
        assert_eq!(tree.entries_under(&selected).count(), 1);
        assert!(folder.selective_idle(&tree)?);
        {
            let mut index = folder.index.lock().unwrap();
            index.selected.insert(selected.clone());
        }
        assert!(!folder.selective_idle(&tree)?);
        {
            let mut index = folder.index.lock().unwrap();
            index.excluded.insert(selected);
        }
        assert!(folder.selective_idle(&tree)?);
        folder.index.lock().unwrap().selected.insert(live);
        assert!(!folder.selective_idle(&tree)?);
        Ok(())
    }

    #[test]
    fn availability_encoder_prefers_unselected_over_complete() -> Result<()> {
        let owner = ShareKey::generate(Some(2), None)?;
        let mut entries = BTreeMap::new();
        entries.insert(
            vec![b"empty.txt".to_vec()],
            dict([(
                "main",
                dict([("state", int(1)), ("type", int(1)), ("npieces", int(0))]),
            )]),
        );
        entries.insert(
            vec![b"gone.txt".to_vec()],
            dict([(
                "main",
                dict([("state", int(2)), ("type", int(1)), ("npieces", int(1))]),
            )]),
        );
        let mut kept = dict([(
            "main",
            dict([("state", int(1)), ("type", int(1)), ("npieces", int(2))]),
        )]);
        kept.put("have", int(2));
        entries.insert(vec![b"kept.bin".to_vec()], kept);
        let mut tree = Tree::new(entries, &owner)?;
        tree.unselected.insert(vec![b"empty.txt".to_vec()]);
        tree.unselected.insert(vec![b"kept.bin".to_vec()]);
        assert_eq!(tree.availability(&owner)?.1, &[8, 2, 8]);
        Ok(())
    }

    #[test]
    fn index_unselected_batch_reconciles_markers_on_unchanged_scans() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        fs::create_dir_all(root.join("sub"))?;
        let rw = ShareKey::generate(Some(2), None)?;
        let ro = ShareKey::parse(&rw.read_key())?;
        let prefs = Preferences {
            selective: true,
            placeholders: true,
            ..Preferences::default()
        };
        let folder = Folder::new(
            root.clone(),
            ro,
            dir.path().join("index"),
            [3; 20],
            false,
            prefs,
        )?;
        let a = signed_file(&rw, &[b"a.txt"], 5, 1)?;
        let b = signed_file(&rw, &[b"sub", b"b.txt"], 5, 1)?;
        let c = signed_file(&rw, &[b"missing", b"deep", b"c.txt"], 5, 1)?;

        let handled = folder.index_unselected_batch(&[&a, &b, &c], false)?;
        assert_eq!(handled, vec![true, true, true]);
        assert_eq!(folder.tree()?.entries.len(), 3);

        folder.scan()?;
        assert!(root.join("a.txt.rsls").exists());
        assert!(root.join("sub/b.txt.rsls").exists());

        let marker = root.join("a.txt.rsls");
        let contents = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        // An event/peer refresh may skip the unchanged index; a normal scan
        // must still check the local filesystem.
        folder.scan_for_reconcile()?;
        assert!(!marker.exists());
        folder.scan()?;
        assert_eq!(fs::read(&marker)?, contents);

        // A local collision prevents creating the marker but must not be
        // overwritten or prevent a later scan from retrying.
        fs::remove_file(&marker)?;
        fs::create_dir(&marker)?;
        folder.scan()?;
        assert!(marker.is_dir());
        fs::remove_dir(&marker)?;
        folder.scan()?;
        assert_eq!(fs::read(&marker)?, contents);
        Ok(())
    }
}

#[cfg(test)]
mod index_batch_tests {
    use super::*;
    use crate::daemon::sqlite_store::{FileRow, SqliteStore};
    use rusqlite::Connection;

    fn sign_file(key: &ShareKey, n: usize, state: usize) -> Result<Value> {
        key.sign(dict([
            (
                "path",
                path_value(&vec![format!("entry-{n:04}").into_bytes()]),
            ),
            ("owner", bytes([3; 20])),
            ("time", int(state)),
            ("type", int(1)),
            ("state", int(state)),
            ("size", int(0)),
            ("perm", int(0o644)),
        ]))
    }

    #[test]
    fn unselected_index_import_commits_bounded_batches_and_retries_after_restart() -> Result<()> {
        let state = tempfile::tempdir()?;
        let share = tempfile::tempdir()?;
        let db = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        db.execute("INSERT INTO folders VALUES ('test', '{}')", [])?;
        let stored = StoredIndex {
            id: "test".into(),
            state: state.path().into(),
        };
        let owner = ShareKey::generate(Some(2), None)?;
        let open = || {
            Folder::new_stored(
                share.path().into(),
                ShareKey::parse(&owner.read_key())?,
                [7; 20],
                false,
                Preferences {
                    selective: true,
                    placeholders: true,
                    ..Preferences::default()
                },
                stored.clone(),
            )
        };
        let receiver = open()?;
        let public = owner.signer.as_ref().unwrap().verifying_key();
        receiver.remember_public(public.as_bytes())?;
        let entries = (0..260)
            .map(|n| sign_file(&owner, n, 1))
            .collect::<Result<Vec<_>>>()?;
        for entry in &entries {
            receiver.key.verify_entry(Some(&public), entry)?;
        }
        let inputs: Vec<_> = entries.iter().collect();
        let sqlite = SqliteStore::open(state.path())?;
        db.execute_batch(
            "CREATE TRIGGER fail_batch BEFORE INSERT ON files
             WHEN CAST(NEW.path AS TEXT) = 'entry-0129'
             BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
        )?;
        assert!(receiver.index_unselected_batch(&inputs, true).is_err());
        assert_eq!(sqlite.files("test")?.len(), 128);
        assert_eq!(receiver.index.lock().unwrap().entries.len(), 128);
        assert!(!share.path().join("entry-0128.rsls").exists());
        drop(receiver);

        db.execute_batch("DROP TRIGGER fail_batch")?;
        let receiver = open()?;
        receiver.index_unselected_batch(&inputs, true)?;
        receiver.refresh_markers_if_needed()?;
        assert_eq!(sqlite.files("test")?.len(), entries.len());
        assert!(share.path().join("entry-0000.rsls").is_file());
        assert!(share.path().join("entry-0259.rsls").is_file());
        drop(receiver);

        let reopened = open()?;
        let index = reopened.index.lock().unwrap();
        for (actual, expected) in index.entries.values().zip(&entries) {
            assert_eq!(actual.entry.field("main")?, expected.field("main")?);
            assert_eq!(actual.entry.data("sig")?, expected.data("sig")?);
        }
        assert_eq!(index.entries.len(), entries.len());
        Ok(())
    }

    #[test]
    fn explicit_removal_commit_failure_keeps_observed_file_and_selection() -> Result<()> {
        let state = tempfile::tempdir()?;
        let share = tempfile::tempdir()?;
        let db = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        let key = ShareKey::generate(Some(2), None)?;
        db.execute(
            "INSERT INTO folders VALUES ('test', ?1)",
            [serde_json::json!({"id":"test","key":key.text,"format":"A","name":"fixture","path":share.path()}).to_string()],
        )?;
        let stored = StoredIndex {
            id: "test".into(),
            state: state.path().into(),
        };
        let folder = Folder::new_stored(
            share.path().into(),
            ShareKey::parse(&key.text)?,
            [7; 20],
            false,
            Preferences {
                selective: true,
                deletetotrash: false,
                ..Preferences::default()
            },
            stored,
        )?;
        let target = share.path().join("keep.txt");
        fs::write(&target, b"last local copy")?;
        folder.scan()?;
        let path = vec![b"keep.txt".to_vec()];
        let id = hex::encode(crate::crypto::sha1(&[b"keep.txt"]));
        assert!(folder.select(&id, true, false)?);
        let original = folder.index.lock().unwrap().entries[&path].entry.clone();
        db.execute_batch(
            "CREATE TRIGGER fail_remove BEFORE INSERT ON files
             WHEN CAST(NEW.path AS TEXT) = 'keep.txt'
             BEGIN SELECT RAISE(ABORT, 'test removal commit failure'); END;",
        )?;
        assert!(folder.select(&id, false, true).is_err());
        assert_eq!(fs::read(&target)?, b"last local copy");
        assert!(folder.selected(&path));
        assert_eq!(folder.index.lock().unwrap().entries[&path].entry, original);
        let store = SqliteStore::open(state.path())?;
        let config = store.folder_config("test")?.unwrap();
        assert_eq!(config["selected"], serde_json::json!(["6b6565702e747874"]));
        assert_eq!(config["excluded"], serde_json::json!([]));
        let rows = store.files("test")?;
        assert_eq!(rows.len(), 1);
        assert_eq!(decode(&rows[0].entry)?, original);
        assert!(!fs::read_dir(share.path())?
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".evicted")));
        Ok(())
    }

    #[test]
    fn absent_tombstones_commit_a_bounded_prefix_and_retry_after_failed_batch() -> Result<()> {
        let state = tempfile::tempdir()?;
        let share = tempfile::tempdir()?;
        let db = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        db.execute("INSERT INTO folders VALUES ('test', '{}')", [])?;
        let stored = StoredIndex {
            id: "test".into(),
            state: state.path().into(),
        };
        let owner = ShareKey::generate(Some(2), None)?;
        let open = || {
            Folder::new_stored(
                share.path().into(),
                ShareKey::parse(&owner.read_key())?,
                [7; 20],
                false,
                Preferences {
                    selective: true,
                    placeholders: true,
                    ..Preferences::default()
                },
                stored.clone(),
            )
        };
        let receiver = open()?;
        let public = owner.signer.as_ref().unwrap().verifying_key();
        receiver.remember_public(public.as_bytes())?;
        let entries = (0..260)
            .map(|n| sign_file(&owner, n, 2))
            .collect::<Result<Vec<_>>>()?;
        for entry in &entries {
            receiver.key.verify_entry(Some(&public), entry)?;
        }
        // Persist a live unselected file to create a real owned placeholder.
        assert_eq!(
            receiver.index_unselected_batch(&[&sign_file(&owner, 128, 1)?], true)?,
            vec![true]
        );
        let sqlite = SqliteStore::open(state.path())?;
        for n in [0, 128, 999] {
            let name = format!("entry-{n:04}");
            sqlite.put_partial(
                "test",
                &FileRow {
                    path: name.into_bytes(),
                    entry: encode(&sign_file(&owner, n, 1)?),
                    stamp: None,
                    info: Some(vec![0]),
                },
            )?;
        }
        let marker = share.path().join("entry-0128.rsls");
        assert!(marker.is_file());
        assert_eq!(receiver.apply_absent_tombstones(&entries)?, 128);
        assert_eq!(sqlite.files("test")?.len(), 129);
        assert!(sqlite.partial_entry("test", b"entry-0000")?.is_none());

        db.execute_batch(
            "CREATE TRIGGER fail_batch BEFORE INSERT ON files
             WHEN CAST(NEW.path AS TEXT) = 'entry-0129'
             BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
        )?;
        assert!(receiver.apply_absent_tombstones(&entries[128..]).is_err());
        assert_eq!(sqlite.files("test")?.len(), 129);
        assert_eq!(
            receiver.index.lock().unwrap().entries[&vec![b"entry-0128".to_vec()]]
                .entry
                .data("sig")?,
            sign_file(&owner, 128, 1)?.data("sig")?,
        );
        assert!(sqlite.partial_entry("test", b"entry-0128")?.is_some());
        assert!(marker.is_file());
        drop(receiver);

        db.execute_batch("DROP TRIGGER fail_batch")?;
        let receiver = open()?;
        // Retry the whole manifest. Already durable tombstones are skipped.
        let mut offset = 0;
        while offset < entries.len() {
            let consumed = receiver.apply_absent_tombstones(&entries[offset..])?;
            assert!((1..=128).contains(&consumed));
            offset += consumed;
        }
        assert!(sqlite.partial_entry("test", b"entry-0128")?.is_none());
        assert!(sqlite.partial_entry("test", b"entry-0999")?.is_some());
        assert!(!marker.exists());
        drop(receiver);
        let reopened = open()?;
        let signed: Vec<_> = reopened
            .index
            .lock()
            .unwrap()
            .entries
            .values()
            .map(|r| r.entry.clone())
            .collect();
        assert_eq!(signed, entries);
        Ok(())
    }
}

#[cfg(test)]
mod volume_name_tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    fn folder(root: PathBuf, storage: PathBuf, volume: VolumeBehavior) -> Result<Folder> {
        Ok(Folder::new(
            root,
            ShareKey::generate(Some(2), None)?,
            storage,
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(volume))
    }

    fn signed_file(key: &ShareKey, path: &[&[u8]], size: usize, have: usize) -> Result<Value> {
        let relative: RelativePath = path.iter().map(|part| part.to_vec()).collect();
        let mut main = dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(&relative)),
            ("time", int(10)),
            ("otime", int(1)),
            ("type", int(1)),
            ("state", int(1)),
            ("size", int(size)),
            ("npieces", int(usize::from(size > 0))),
            ("perm", int(0o644)),
        ]);
        if size > 0 {
            main.put("hash", bytes(vec![0; key.digest_size()]));
        }
        let mut entry = key.sign(main)?;
        entry.put("have", int(have));
        Ok(entry)
    }

    fn live_paths(folder: &Folder) -> Result<BTreeSet<RelativePath>> {
        let index = folder.index.lock().unwrap();
        let mut live = BTreeSet::new();
        for record in index.entries.values() {
            if let Some(path) = live_logical_path(folder, record)? {
                live.insert(path);
            }
        }
        Ok(live)
    }

    #[test]
    fn detect_volume_matches_real_filesystem() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let detected = volume::detect_volume(temp.path());
        fs::write(temp.path().join("Aa"), b"x")?;
        let listed = volume::list_names(temp.path()).unwrap_or_default();
        let insensitive =
            temp.path().join("aa").exists() && !listed.iter().any(|name| name == b"aa");
        assert_eq!(detected.case_insensitive, insensitive);
        Ok(())
    }

    #[test]
    fn case_sensitive_volume_keeps_distinct_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let detected = volume::detect_volume(&root);
        let folder = folder(
            root.clone(),
            temp.path().join("index"),
            VolumeBehavior::default(),
        )?;
        if detected.case_insensitive {
            fs::write(root.join("Readme.md"), b"one")?;
            folder.scan()?;
            assert_eq!(
                live_paths(&folder)?,
                BTreeSet::from([vec![b"Readme.md".to_vec()]])
            );
            return Ok(());
        }
        fs::write(root.join("README.md"), b"upper")?;
        fs::write(root.join("Readme.md"), b"mixed")?;
        folder.scan()?;
        assert_eq!(
            live_paths(&folder)?,
            BTreeSet::from([vec![b"README.md".to_vec()], vec![b"Readme.md".to_vec()]])
        );
        Ok(())
    }

    #[test]
    fn case_only_rename_rescans_and_restarts() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let storage = temp.path().join("index");
        let volume = VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: false,
            utf8_only: false,
            name_max: None,
            windows_names: false,
        };
        let key = ShareKey::generate(Some(2), None)?;
        let key_text = key.text.clone();
        let folder = Folder::new(
            root.clone(),
            key,
            storage.clone(),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(volume);
        fs::write(root.join("foo.txt"), b"original contents")?;
        folder.scan()?;
        fs::rename(root.join("foo.txt"), root.join("Foo.txt"))?;
        folder.scan()?;
        assert_eq!(
            live_paths(&folder)?,
            BTreeSet::from([vec![b"Foo.txt".to_vec()]])
        );
        assert_eq!(fs::read(root.join("Foo.txt"))?, b"original contents");
        folder.scan()?;
        let restarted = Folder::new(
            root.clone(),
            ShareKey::parse(&key_text)?,
            storage,
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(volume);
        restarted.scan()?;
        assert_eq!(
            live_paths(&restarted)?,
            BTreeSet::from([vec![b"Foo.txt".to_vec()]])
        );
        fs::rename(root.join("Foo.txt"), root.join("foo.txt"))?;
        restarted.scan()?;
        assert_eq!(
            live_paths(&restarted)?,
            BTreeSet::from([vec![b"foo.txt".to_vec()]])
        );
        Ok(())
    }

    #[test]
    fn equivalent_collision_preserves_destination_bytes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: false,
            utf8_only: false,
            name_max: None,
            windows_names: false,
        });
        fs::write(root.join("README.md"), b"destination")?;
        folder.scan()?;
        let incoming = signed_file(&rw, &[b"Readme.md"], 0, 0)?;
        let remote_live =
            BTreeSet::from([vec![b"README.md".to_vec()], vec![b"Readme.md".to_vec()]]);
        folder.apply_without_data_deferred(&incoming, &remote_live)?;
        assert_eq!(fs::read(root.join("README.md"))?, b"destination");
        assert!(folder.name_conflict_message().is_some());
        folder.scan()?;
        assert_eq!(fs::read(root.join("README.md"))?, b"destination");
        Ok(())
    }

    #[test]
    fn nfc_nfd_collision_preserves_destination_bytes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: true,
            utf8_only: false,
            name_max: None,
            windows_names: false,
        });
        let local: String = "café.txt".nfc().collect();
        let remote: String = "café.txt".nfd().collect();
        fs::write(root.join(&local), b"nfc-bytes")?;
        folder.scan()?;
        let incoming = signed_file(&rw, &[remote.as_bytes()], 0, 0)?;
        let remote_live = BTreeSet::from([
            vec![local.as_bytes().to_vec()],
            vec![remote.as_bytes().to_vec()],
        ]);
        folder.apply_without_data_deferred(&incoming, &remote_live)?;
        assert_eq!(fs::read(root.join(&local))?, b"nfc-bytes");
        assert!(folder.name_conflict_message().is_some());
        Ok(())
    }

    #[test]
    fn directory_rename_and_reserved_alias_protect_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: false,
            utf8_only: false,
            name_max: None,
            windows_names: false,
        });
        fs::create_dir(root.join(".sync"))?;
        fs::write(root.join(".sync").join("ID"), b"keep-metadata")?;
        fs::create_dir(root.join("Docs"))?;
        fs::write(root.join("Docs").join("a.txt"), b"dir")?;
        folder.scan()?;
        fs::rename(root.join("Docs"), root.join("docs"))?;
        folder.scan()?;
        assert_eq!(
            live_paths(&folder)?,
            BTreeSet::from([
                vec![b"docs".to_vec()],
                vec![b"docs".to_vec(), b"a.txt".to_vec()]
            ])
        );
        let main = dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(&vec![b".SYNC".to_vec()])),
            ("time", int(10)),
            ("otime", int(1)),
            ("type", int(2)),
            ("state", int(1)),
            ("perm", int(0o755)),
        ]);
        let incoming = rw.sign(main)?;
        folder.apply_without_data(&incoming)?;
        assert_eq!(fs::read(root.join(".sync").join("ID"))?, b"keep-metadata");
        Ok(())
    }

    #[test]
    fn oversized_f_replica_paths_preserve_signed_history() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let storage = temp.path().join("index");
        let writer = ShareKey::generate(Some(3), Some(true))?;
        let replica_key = writer.cipher_key().unwrap();
        let volume = VolumeBehavior {
            name_max: Some(255),
            ..VolumeBehavior::default()
        };
        let open = || -> Result<Folder> {
            Ok(Folder::new(
                root.clone(),
                ShareKey::parse(&replica_key)?,
                storage.clone(),
                [2; 20],
                false,
                Preferences::default(),
            )?
            .with_volume_behavior(volume))
        };
        let folder = open()?;
        folder.remember_public(writer.signer.as_ref().unwrap().verifying_key().as_bytes())?;
        let accepted = vec![b'a'; 143];
        let rejected = vec![b'b'; 144];
        let accepted_entry = signed_file(&writer, &[&accepted], 0, 0)?;
        let rejected_entry = signed_file(&writer, &[&rejected], 10, 1)?;
        let accepted_wire = writer.wire_path(&vec![accepted]);
        let rejected_wire = writer.wire_path(&vec![rejected.clone()]);
        assert_eq!(accepted_wire[0].len(), 244);
        assert_eq!(rejected_wire[0].len(), 269);
        let child = "界".repeat(48).into_bytes();
        let nested_wire = writer.wire_path(&vec![b"nested".to_vec(), child]);
        assert_eq!(nested_wire[1].len(), 256);
        assert!(volume
            .encrypted_name_error(&nested_wire)
            .unwrap()
            .contains("component 2"));

        assert!(folder.begin(&rejected_entry)?.is_none());
        assert!(folder
            .name_conflict_message()
            .unwrap()
            .contains("NAME_MAX=255"));
        assert!(folder.begin(&rejected_entry)?.is_none());
        assert_eq!(
            folder.tree()?.entries[&rejected_wire].number_or("have", 0)?,
            0
        );
        folder.apply_without_data(&accepted_entry)?;
        assert!(root.join(OsStr::from_bytes(&accepted_wire[0])).is_file());
        assert!(!folder.materialized(&rejected_wire, rejected_entry.data("sig")?)?);
        drop(folder);
        let restarted = open()?;
        restarted.scan()?;
        assert!(restarted
            .name_conflict_message()
            .unwrap()
            .contains("NAME_MAX=255"));
        assert_eq!(
            restarted.index.lock().unwrap().entries[&rejected_wire]
                .entry
                .data("sig")?,
            rejected_entry.data("sig")?
        );
        let deleted = writer.sign(dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(&vec![rejected])),
            ("time", int(20)),
            ("otime", int(2)),
            ("type", int(1)),
            ("state", int(2)),
            ("size", int(0)),
        ]))?;
        restarted.apply_without_data(&deleted)?;
        assert!(restarted.name_conflict_message().is_none());
        assert_eq!(
            restarted.index.lock().unwrap().entries[&rejected_wire]
                .entry
                .field("main")?
                .num("state")?,
            2
        );
        Ok(())
    }

    #[test]
    fn windows_name_policy_preserves_signed_history_and_local_file() -> Result<()> {
        // A real directory with the Windows policy selected tests index safety,
        // not the underlying Win32/NTFS filesystem semantics.
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let storage = temp.path().join("index");
        let rw = ShareKey::generate(Some(2), None)?;
        let volume = VolumeBehavior {
            windows_names: true,
            ..VolumeBehavior::default()
        };
        let open = || -> Result<Folder> {
            Ok(Folder::new(
                root.clone(),
                ShareKey::parse(&rw.text)?,
                storage.clone(),
                [2; 20],
                false,
                Preferences::default(),
            )?
            .with_volume_behavior(volume))
        };
        let folder = open()?;
        fs::write(root.join("document"), b"local")?;
        folder.scan()?;
        let bad_bytes = b"document.";
        let bad_path = vec![bad_bytes.to_vec()];
        let bad = signed_file(&rw, &[bad_bytes], 12, 1)?;
        assert!(folder.begin(&bad)?.is_none());
        assert!(folder
            .name_conflict_message()
            .unwrap()
            .contains("trailing space or dot"));
        assert!(!root.join(OsStr::from_bytes(bad_bytes)).exists());
        assert_eq!(fs::read(root.join("document"))?, b"local");

        let mut new_main = bad.field("main")?.clone();
        new_main.put("time", int(201));
        new_main.put("otime", int(2));
        let updated = rw.sign(new_main.clone())?;
        assert!(folder.begin(&updated)?.is_none());
        assert_eq!(
            folder.index.lock().unwrap().entries[&bad_path]
                .entry
                .data("sig")?,
            updated.data("sig")?
        );
        let sibling = signed_file(&rw, &[b"sibling.txt"], 0, 0)?;
        folder.apply_without_data(&sibling)?;
        folder.scan()?;
        drop(folder);

        let restarted = open()?;
        restarted.scan()?;
        assert!(restarted
            .name_conflict_message()
            .unwrap()
            .contains("trailing space or dot"));
        assert!(!restarted.materialized(&bad_path, updated.data("sig")?)?);
        {
            let index = restarted.index.lock().unwrap();
            let retained = &index.entries[&bad_path].entry;
            assert_eq!(retained.data("sig")?, updated.data("sig")?);
            assert_eq!(read_path(retained.field("main")?.field("path")?)?, bad_path);
            assert_eq!(retained.field("main")?.num("state")?, 1);
        }
        new_main.put("state", int(2));
        new_main.put("size", int(0));
        new_main.put("time", int(202));
        new_main.put("otime", int(3));
        let deleted = rw.sign(new_main)?;
        restarted.apply_without_data(&deleted)?;
        assert!(restarted.name_conflict_message().is_none());
        assert_eq!(
            restarted.index.lock().unwrap().entries[&bad_path]
                .entry
                .data("sig")?,
            deleted.data("sig")?
        );
        assert_eq!(fs::read(root.join("document"))?, b"local");
        assert!(root.join("sibling.txt").is_file());
        Ok(())
    }

    #[test]
    fn unrepresentable_non_utf8_path_is_isolated_on_utf8_only_volume() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let storage = temp.path().join("index");
        let rw = ShareKey::generate(Some(2), None)?;
        let volume = VolumeBehavior {
            case_insensitive: false,
            unicode_normalizing: false,
            utf8_only: true,
            name_max: None,
            windows_names: false,
        };
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            storage.clone(),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(volume);

        // Non-empty non-UTF-8 file via begin() is isolated and never written to disk.
        let bad_bytes = b"non-utf8-\xff.txt";
        let non_empty_bad = signed_file(&rw, &[bad_bytes], 12, 1)?;
        assert!(folder.begin(&non_empty_bad)?.is_none());
        let message = folder
            .name_conflict_message()
            .expect("expected unrepresentable name conflict");
        assert!(message.contains("non-UTF-8"));
        assert!(!root.join(OsStr::from_bytes(bad_bytes)).exists());
        // Re-applying the same entry does not retry endlessly.
        assert!(folder.begin(&non_empty_bad)?.is_none());

        // Unrelated valid UTF-8 sibling files continue syncing cleanly.
        let sibling = signed_file(&rw, &[b"sibling.txt"], 0, 0)?;
        folder.apply_without_data(&sibling)?;
        assert!(root.join("sibling.txt").is_file());

        // Rescanning and restarting do not publish a false deletion for the isolated entry.
        folder.scan()?;
        let bad_wire = vec![bad_bytes.to_vec()];
        assert_eq!(
            folder.index.lock().unwrap().entries[&bad_wire]
                .entry
                .field("main")?
                .num("state")?,
            1
        );
        drop(folder);
        let restarted = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            storage,
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(volume);
        restarted.scan()?;
        assert_eq!(
            restarted.index.lock().unwrap().entries[&bad_wire]
                .entry
                .field("main")?
                .num("state")?,
            1
        );
        assert!(restarted.begin(&non_empty_bad)?.is_none());
        assert!(restarted.name_conflict_message().is_some());

        // Remote deletion clears the isolated conflict cleanly without touching disk.
        let mut deleted_main = dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(&bad_wire)),
            ("time", int(20)),
            ("otime", int(2)),
            ("type", int(1)),
            ("state", int(2)),
            ("size", int(0)),
            ("perm", int(0o644)),
        ]);
        deleted_main.put("mtime", int(20));
        let deleted = rw.sign(deleted_main)?;
        restarted.apply_without_data(&deleted)?;
        assert!(restarted.name_conflict_message().is_none());
        assert_eq!(
            restarted.index.lock().unwrap().entries[&bad_wire]
                .entry
                .field("main")?
                .num("state")?,
            2
        );
        Ok(())
    }

    #[test]
    fn remote_case_only_rename_of_non_empty_file_does_not_conflict() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let rw = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&rw.text)?,
            temp.path().join("index"),
            [2; 20],
            false,
            Preferences::default(),
        )?
        .with_volume_behavior(VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: false,
            utf8_only: false,
            name_max: None,
            windows_names: false,
        });
        fs::write(root.join("foo.txt"), b"rename-payload")?;
        folder.scan()?;
        let payload = b"rename-payload";
        let source = NamedTempFile::new_in(temp.path())?;
        fs::write(source.path(), payload)?;
        let info = make_info(source.as_file(), stamp(&source.as_file().metadata()?), &rw)?;
        let mut main = signed_file(&rw, &[b"Foo.txt"], payload.len(), 1)?
            .field("main")?
            .clone();
        main.put("hash", bytes(content_hash(&info, &rw)?));
        let entry = rw.sign(main)?;
        folder
            .key
            .verify_entry(Some(&rw.signer.as_ref().unwrap().verifying_key()), &entry)?;
        let remote_live = Arc::new(BTreeSet::from([vec![b"Foo.txt".to_vec()]]));
        // Without an offering peer's evidence (e.g. background cached
        // completion), do not turn an equivalent-name check into a conflict.
        assert!(folder.begin(&entry)?.is_none());
        assert!(folder.name_conflict_message().is_none());
        // A scan can occur immediately after the remote list was received.
        folder.scan()?;
        let incoming = folder
            .begin_with_remote_live(&entry, Some(Arc::clone(&remote_live)))?
            .context("remote rename should have its own live paths")?;
        let cached = folder
            .piece_store(&entry, incoming.baseline())?
            .context("stage")?;
        cached.metadata(&entry, &info, &folder.key)?;
        cached.put(0, payload)?;
        // Another peer's simultaneous view includes both spellings; it is
        // a conflict under that snapshot, not under the first peer's.
        let other = BTreeSet::from([vec![b"foo.txt".to_vec()], vec![b"Foo.txt".to_vec()]]);
        assert!(folder
            .plan_with_rules(&entry, &folder.index.lock().unwrap(), None, Some(&other))?
            .context("other peer's collision")?
            .conflict
            .is_some());
        folder.scan()?;
        assert!(folder.finish(incoming, info, &cached, || Ok(()))?);
        cached.clear()?;
        assert!(folder.name_conflict_message().is_none());
        assert_eq!(fs::read(root.join("Foo.txt"))?, payload);
        assert!(volume::list_names(&root)
            .context("directory listing")?
            .iter()
            .any(|name| name == b"Foo.txt"));
        assert!(!volume::list_names(&root)
            .context("directory listing")?
            .iter()
            .any(|name| name == b"foo.txt"));
        Ok(())
    }

    #[test]
    fn same_owner_edits_cycle_write_times() -> Result<()> {
        let peer = [2_u8; 20];
        let other = [3_u8; 20];
        assert_eq!(next_write_times(None, &peer), 1);

        let first = dict([
            ("state", int(1)),
            ("owner", bytes(peer)),
            ("write_times", Value::Int(1)),
        ]);
        assert_eq!(next_write_times(Some(&first), &peer), 2);

        let second = dict([
            ("state", int(1)),
            ("owner", bytes(peer)),
            ("write_times", Value::Int(2)),
        ]);
        assert_eq!(next_write_times(Some(&second), &peer), 3);

        let third = dict([
            ("state", int(1)),
            ("owner", bytes(peer)),
            ("write_times", Value::Int(3)),
        ]);
        assert_eq!(next_write_times(Some(&third), &peer), 1);

        let foreign = dict([
            ("state", int(1)),
            ("owner", bytes(other)),
            ("write_times", Value::Int(2)),
        ]);
        assert_eq!(next_write_times(Some(&foreign), &peer), 1);

        let deleted = dict([
            ("state", int(2)),
            ("owner", bytes(peer)),
            ("write_times", Value::Int(2)),
        ]);
        assert_eq!(next_write_times(Some(&deleted), &peer), 1);
        Ok(())
    }
}
