// SPDX-License-Identifier: MPL-2.0

use std::cell::{Cell, OnceCell};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, Weak};

use anyhow::{ensure, Context, Result};
use rustix::fs::{self as unix, Mode, OFlags};
use sha2::{Digest, Sha256};

use crate::bencode::{decode, encode, Value};
use crate::crypto::{crypt_piece, decrypt_piece_hashes, read_path, sha1, RelativePath, ShareKey};
use crate::daemon::sqlite_store::{FileRow, SqliteStore, StoredFingerprint};
use crate::transfer::validate_info;

use super::{entry_path, Folder, Index, OpenDirectory, Stamp, StoredIndex};

fn sync_piece(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // Match Python's fsync without requesting a full device cache flush for
        // each piece. The range is durable before its SQLite progress is set.
        rustix::fs::fsync(file)?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_data()
    }
}

pub(crate) fn stage_name(path: &RelativePath) -> String {
    let bytes: Vec<_> = path
        .iter()
        .flat_map(|part| part.iter().copied().chain(std::iter::once(0)))
        .collect();
    format!("{}.!sync", hex::encode_upper(sha1(&[&bytes])))
}

#[derive(Clone)]
enum StageState {
    Managed(StoredIndex),
    Cli(PathBuf),
}

impl StageState {
    fn open(&self, create: bool) -> Result<Option<SqliteStore>> {
        match self {
            Self::Managed(stored) => Ok(Some(SqliteStore::open(&stored.state)?)),
            Self::Cli(path) => SqliteStore::open_cli_stage(path, create),
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Managed(stored) => &stored.id,
            Self::Cli(_) => "cli",
        }
    }
}

type StageLocation = ([u64; 2], String);
static LEASES: OnceLock<Mutex<HashMap<StageLocation, Weak<RawStageLease>>>> = OnceLock::new();

struct RawStageLease {
    // One OS-exclusive lock per raw inode. In-process transfers may share
    // the lease only for the same signed generation and claim disjoint pieces.
    file: File,
    signature: Vec<u8>,
    retired: RwLock<bool>,
    claimed: Mutex<HashSet<usize>>,
}

pub(crate) struct PieceClaim(Arc<RawStageLease>, usize);

impl Drop for PieceClaim {
    fn drop(&mut self) {
        self.0.claimed.lock().unwrap().remove(&self.1);
    }
}

pub(crate) struct Pieces {
    opened: OpenDirectory,
    name: String,
    lease: Arc<RawStageLease>,
    marker: Option<File>,
    state: StageState,
    path: Vec<u8>,
    signature: Vec<u8>,
    initial: Option<Stamp>,
    layout: OnceCell<(usize, usize)>,
    plaintext_digests: OnceCell<Option<Vec<u8>>>,
    encryption: OnceCell<Option<[u8; 16]>>,
    database: OnceCell<SqliteStore>,
    row: OnceCell<FileRow>,
    advertised: Cell<bool>,
}

pub(super) struct Partial {
    pub(super) entry: Value,
    pub(super) info: Value,
    pub(super) stage: Option<File>,
    pub(super) marker: Option<File>,
    pub(super) have: Vec<bool>,
}

impl Pieces {
    fn file(&self) -> &File {
        &self.lease.file
    }

    fn active(&self) -> Result<RwLockReadGuard<'_, bool>> {
        let retired = self.lease.retired.read().unwrap();
        ensure!(!*retired, "signed stage has been retired");
        Ok(retired)
    }

    pub(crate) fn claim(&self, index: usize) -> Result<Option<PieceClaim>> {
        let _active = self.active()?;
        if self.lease.claimed.lock().unwrap().insert(index) {
            Ok(Some(PieceClaim(Arc::clone(&self.lease), index)))
        } else {
            Ok(None)
        }
    }

    fn verify_stage_identity(&self) -> Result<()> {
        ensure!(
            self.file().metadata()?.nlink() == 1
                && same_stage_at(&self.opened, &self.name, self.file())?,
            "stage file was replaced while in use"
        );
        Ok(())
    }

    fn sync_stage(&self) -> Result<()> {
        sync_piece(self.file())?;
        self.verify_stage_identity()
    }

    fn db(&self) -> Result<&SqliteStore> {
        self.database.get().context("missing signed stage metadata")
    }

    fn advertise(&self) -> Result<()> {
        if !self.advertised.get() {
            self.db()?.put_partial(
                self.state.id(),
                self.row.get().context("missing signed stage row")?,
            )?;
            self.advertised.set(true);
        }
        Ok(())
    }

    pub(crate) fn metadata(&self, entry: &Value, info: &Value, key: &ShareKey) -> Result<()> {
        let _active = self.active()?;
        if self.layout.get().is_some() {
            return Ok(());
        }
        let layout = validate_info(info, entry, key)?;
        let plaintext = key
            .encryption
            .as_ref()
            .map(|key| decrypt_piece_hashes(info, key))
            .transpose()?;
        let row = FileRow {
            path: self.path.clone(),
            entry: encode(entry),
            info: Some(encode(info)),
            stamp: self
                .initial
                .map(super::stored_index::encode_stamp)
                .transpose()?,
        };
        let db = self.state.open(true)?.context("missing stage database")?;
        if let Some(previous) = db.partial_entry(self.state.id(), &self.path)? {
            let previous = decode(&previous)?;
            ensure!(
                previous.data("sig")? == self.signature || super::newer(entry, &previous, key)?,
                "stale signed stage version"
            );
        }
        let _ = self.database.set(db);
        let _ = self.row.set(row);
        let _ = self.plaintext_digests.set(plaintext);
        let _ = self.encryption.set(key.encryption);
        let _ = self.layout.set(layout);
        Ok(())
    }

    fn bounds(&self, index: usize) -> Result<(u64, usize)> {
        let &(size, length) = self.layout.get().context("missing signed stage layout")?;
        let offset = index
            .checked_mul(length)
            .filter(|&start| start < size)
            .context("stage piece index out of bounds")?;
        Ok((offset as u64, length.min(size - offset)))
    }

    pub(crate) fn get(
        &self,
        index: usize,
        size: usize,
        digest: &[u8],
        key: &ShareKey,
    ) -> Result<Option<Vec<u8>>> {
        let _active = self.active()?;
        let (start, expected_size) = self.bounds(index)?;
        ensure!(size == expected_size, "invalid stage piece size");
        if self
            .db()?
            .stage_len(self.state.id(), &self.path, &self.signature, index)?
            != size
        {
            return Ok(None);
        }
        let plain = self.plaintext_digests.get().and_then(|v| v.as_deref());
        for file in std::iter::once(self.file()).chain(self.marker.iter()) {
            if let Some(data) = verified_range(
                file,
                start,
                size,
                index,
                digest,
                (key.encryption.as_ref(), plain),
            )? {
                self.advertise()?;
                return Ok(Some(data));
            }
        }
        Ok(None)
    }

    fn convert_representation(&self, bytes: &mut [u8], piece: usize, at: u64, within: usize) {
        // Plaintext when a readable encrypted key is available, otherwise
        // raw wire bytes (including ciphertext-only F shares). CTR applies to
        // just the changed subrange, including non-block-aligned prefixes.
        if let (Some(key), Some(hashes)) = (
            self.encryption.get().and_then(Option::as_ref),
            self.plaintext_digests.get().and_then(Option::as_ref),
        ) {
            crypt_piece(
                bytes,
                key,
                &hashes[piece * 20..(piece + 1) * 20],
                at,
                within,
            );
        }
    }

    fn write_wire(&self, piece: usize, at: u64, within: usize, bytes: &[u8]) -> Result<()> {
        self.verify_stage_identity()?;
        if self.encryption.get().is_some_and(Option::is_some) {
            let mut readable = bytes.to_vec();
            self.convert_representation(&mut readable, piece, at, within);
            self.file().write_all_at(&readable, at + within as u64)?;
        } else {
            self.file().write_all_at(bytes, at + within as u64)?;
        }
        self.sync_stage()
    }

    pub(crate) fn put(&self, index: usize, bytes: &[u8]) -> Result<()> {
        let _active = self.active()?;
        let (start, size) = self.bounds(index)?;
        ensure!(bytes.len() == size, "invalid complete stage piece length");
        self.write_wire(index, start, 0, bytes)?;
        self.db()?
            .set_stage_len(self.state.id(), &self.path, &self.signature, index, size)?;
        self.advertise()
    }

    pub(crate) fn prefix(&self, index: usize, limit: usize) -> Result<Vec<u8>> {
        let _active = self.active()?;
        let (start, size) = self.bounds(index)?;
        ensure!(limit == size, "invalid stage prefix limit");
        let length = self
            .db()?
            .stage_len(self.state.id(), &self.path, &self.signature, index)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        // Full-length ranges must go through get() and are never trusted as
        // prefixes. Failed cached bytes cannot suppress a network fetch.
        if length >= size
            || self.file().metadata()?.len() < start + length as u64
            || next_partial_data(self.file(), start)?
                .is_some_and(|data| data >= start + length as u64)
        {
            self.forget_prefix(index)?;
            return Ok(Vec::new());
        }
        let mut data = vec![0; length];
        match self.file().read_exact_at(&mut data, start) {
            Ok(()) => {
                self.convert_representation(&mut data, index, start, 0);
                Ok(data)
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                self.forget_prefix(index)?;
                Ok(Vec::new())
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn append(&self, index: usize, offset: usize, data: &[u8]) -> Result<()> {
        let _active = self.active()?;
        let (start, size) = self.bounds(index)?;
        let end = offset
            .checked_add(data.len())
            .filter(|&end| end < size)
            .context("invalid stage prefix length")?;
        let db = self.db()?;
        ensure!(
            db.stage_len(self.state.id(), &self.path, &self.signature, index)? == offset,
            "cached piece prefix changed"
        );
        self.write_wire(index, start, offset, data)?;
        db.set_stage_len(self.state.id(), &self.path, &self.signature, index, end)
    }

    pub(crate) fn clear_prefix(&self, index: usize) -> Result<()> {
        let _active = self.active()?;
        self.forget_prefix(index)
    }

    fn forget_prefix(&self, index: usize) -> Result<()> {
        self.db()?
            .set_stage_len(self.state.id(), &self.path, &self.signature, index, 0)
    }

    pub(crate) fn clear(self) -> Result<()> {
        let mut retired = self.lease.retired.write().unwrap();
        if *retired {
            return Ok(());
        }
        self.verify_stage_identity()?;
        // Do not allow any other worker for this raw path to publish progress
        // after the final index was installed.
        *retired = true;
        self.db()?
            .clear_partial_stage(self.state.id(), &self.path, &self.signature)?;
        self.opened.remove_file(self.name.as_bytes())?;
        unix::fsync(&self.opened.0)?;
        Ok(())
    }
}

fn is_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
}

fn same_stage_at(opened: &OpenDirectory, name: &str, file: &File) -> Result<bool> {
    let metadata = file.metadata()?;
    Ok(opened.status(name.as_bytes())?.is_some_and(|current| {
        current.is_file()
            && current.0.st_dev as u64 == metadata.dev()
            && current.0.st_ino as u64 == metadata.ino()
    }))
}

fn optional_file(directory: &OpenDirectory, name: &str) -> Result<Option<File>> {
    match directory.open_file(name.as_bytes()) {
        Ok(file) => Ok(Some(file)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn next_partial_data(file: &File, offset: u64) -> rustix::io::Result<Option<u64>> {
    use rustix::{
        fs::{seek, SeekFrom::Data},
        io::Errno,
    };
    match seek(file, Data(offset)) {
        Ok(next) => Ok(Some(next)),
        Err(Errno::NXIO) => Ok(Some(u64::MAX)),
        Err(err)
            if [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&err) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn next_partial_data(_: &File, _: u64) -> rustix::io::Result<Option<u64>> {
    Ok(None)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn next_partial_hole(file: &File, offset: u64) -> rustix::io::Result<Option<u64>> {
    use rustix::{
        fs::{seek, SeekFrom::Hole},
        io::Errno,
    };
    match seek(file, Hole(offset)) {
        Ok(next) => Ok(Some(next)),
        Err(Errno::NXIO) => Ok(Some(u64::MAX)),
        Err(err)
            if [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&err) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn next_partial_hole(_: &File, _: u64) -> rustix::io::Result<Option<u64>> {
    Ok(None)
}

struct StageAvailability<'a> {
    file: &'a File,
    file_size: u64,
    // When supported one cached data extent covers all of its consecutive
    // pieces; authoritative reads separately authenticate every piece.
    extent: Option<(u64, u64)>,
    seek_supported: bool,
}

impl<'a> StageAvailability<'a> {
    fn new(file: &'a File) -> Result<Self> {
        Ok(Self {
            file,
            file_size: file.metadata()?.len(),
            extent: None,
            seek_supported: true,
        })
    }

    fn may_contain(&mut self, start: u64, end: u64) -> Result<bool> {
        if end > self.file_size {
            return Ok(false);
        }
        if !self.seek_supported {
            return Ok(true);
        }
        if let Some((next_data, hole)) = self.extent {
            if end <= next_data {
                return Ok(false);
            }
            if start < hole {
                return Ok(true);
            }
        }
        let Some(next_data) = next_partial_data(self.file, start)? else {
            self.seek_supported = false;
            return Ok(true);
        };
        let hole = if next_data >= self.file_size {
            u64::MAX
        } else {
            next_partial_hole(self.file, next_data)?.unwrap_or(next_data)
        };
        self.extent = Some((next_data, hole));
        Ok(end > next_data)
    }
}

// A fallback staged range is never advertised or installed merely because it
// lies inside st_size. Skip known holes and authenticate the full signed range.
// Original encrypted-share clients may have staged plaintext; convert that
// case only after verifying the authenticated plaintext digest.
pub(crate) fn verified_range(
    file: &File,
    start: u64,
    size: usize,
    index: usize,
    digest: &[u8],
    (encryption, plain): (Option<&[u8; 16]>, Option<&[u8]>),
) -> Result<Option<Vec<u8>>> {
    let Some(end) = start.checked_add(size as u64) else {
        return Ok(None);
    };
    if end > file.metadata()?.len()
        || next_partial_data(file, start)?.is_some_and(|data| data >= end)
    {
        return Ok(None);
    }
    let mut data = vec![0; size];
    match file.read_exact_at(&mut data, start) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let hash_of = |bytes: &[u8]| {
        if digest.len() == 32 {
            Sha256::digest(bytes).to_vec()
        } else {
            sha1(&[bytes]).to_vec()
        }
    };
    let actual = hash_of(&data);
    if actual == digest {
        return Ok(Some(data));
    }
    if let (Some(encryption), Some(hashes)) = (encryption, plain) {
        let width = digest.len();
        let hash = &hashes[index * width..(index + 1) * width];
        if actual == hash {
            crypt_piece(&mut data, encryption, hash, start, 0);
            if hash_of(&data) == digest {
                return Ok(Some(data));
            }
        }
    }
    Ok(None)
}

impl Folder {
    fn stage_state(&self) -> Result<StageState> {
        if let Some(stored) = &self.stored {
            return Ok(StageState::Managed(stored.clone()));
        }
        let index = self
            .cli_cache
            .as_ref()
            .context("missing one-shot index path")?;
        let mut path = index.as_os_str().to_os_string();
        path.push(".stage.sqlite3");
        Ok(StageState::Cli(path.into()))
    }

    fn stage_directory(&self, create: bool) -> Result<OpenDirectory> {
        OpenDirectory::root(&self.root)?.child(b".sync", create)
    }

    fn stage_marker(&self, path: &RelativePath) -> Result<Option<File>> {
        if !self.preferences().legacy_placeholders {
            return Ok(None);
        }
        let mut components = path.clone();
        components
            .last_mut()
            .context("missing staged path")?
            .extend(b".rsls");
        match super::open_share_file(&self.root, &components) {
            Ok(file) => Ok(Some(file)),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn piece_store(
        &self,
        entry: &Value,
        initial: Option<Stamp>,
    ) -> Result<Option<Pieces>> {
        let logical = self.key.logical(entry.field("main")?)?;
        let relative = read_path(logical.field("path")?)?;
        let opened = self.stage_directory(true)?;
        let name = stage_name(&relative);
        let signature = entry.data("sig")?.to_vec();
        let location = (opened.identity()?, name.clone());
        let lease = {
            let registry = LEASES.get_or_init(|| Mutex::new(HashMap::new()));
            let mut registry = registry.lock().unwrap();
            registry.retain(|_, weak| weak.strong_count() != 0);
            if let Some(lease) = registry.get(&location).and_then(Weak::upgrade) {
                if lease.signature != signature || *lease.retired.read().unwrap() {
                    return Ok(None);
                }
                lease
            } else {
                let file = File::from(unix::openat(
                    &opened.0,
                    name.as_str(),
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::NOFOLLOW
                        | OFlags::NONBLOCK
                        | OFlags::CLOEXEC,
                    Mode::from_bits_truncate(0o600),
                )?);
                let meta = file.metadata()?;
                ensure!(
                    meta.is_file() && meta.nlink() == 1,
                    "expected a regular stage file with exactly one link"
                );
                match fs2::FileExt::try_lock_exclusive(&file) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                    Err(error) => return Err(error.into()),
                }
                if !same_stage_at(&opened, &name, &file)? {
                    return Ok(None);
                }
                unix::fsync(&opened.0)?;
                let lease = Arc::new(RawStageLease {
                    file,
                    signature: signature.clone(),
                    retired: RwLock::new(false),
                    claimed: Mutex::new(HashSet::new()),
                });
                registry.insert(location, Arc::downgrade(&lease));
                lease
            }
        };
        Ok(Some(Pieces {
            opened,
            name,
            lease,
            marker: self.stage_marker(&relative)?,
            state: self.stage_state()?,
            path: entry_path(entry, &self.key)?.join(&b'/'),
            signature,
            initial,
            layout: OnceCell::new(),
            plaintext_digests: OnceCell::new(),
            encryption: OnceCell::new(),
            database: OnceCell::new(),
            row: OnceCell::new(),
            advertised: Cell::new(false),
        }))
    }

    pub(crate) fn import_piece_progress(
        &self,
        entry: &Value,
        info: &Value,
        baseline: Option<Stamp>,
        pieces: &[(usize, usize)],
    ) -> Result<()> {
        let state = self.stage_state()?;
        let db = state
            .open(false)?
            .context("missing migrated stage database")?;
        let path = entry_path(entry, &self.key)?.join(&b'/');
        let signature = entry.data("sig")?;
        db.put_partial(
            state.id(),
            &FileRow {
                path: path.clone(),
                entry: encode(entry),
                info: Some(encode(info)),
                stamp: baseline
                    .map(super::stored_index::encode_stamp)
                    .transpose()?,
            },
        )?;
        for &(index, length) in pieces {
            db.set_stage_len(state.id(), &path, signature, index, length)?;
        }
        Ok(())
    }

    /// Authenticate completed ranges recovered from a stopped managed volume
    /// before advertising them or reporting their verified progress. Normal
    /// live-tree queries keep the inexpensive extent check; every actual
    /// read continues to authenticate its piece independently.
    pub(crate) fn revalidate_staged_pieces(&self) -> Result<()> {
        let index = self.index.lock().unwrap();
        let sources = self.partial_sources(&index)?;
        let state = self.stage_state()?;
        let Some(db) = state.open(false)? else {
            return Ok(());
        };
        for (path, source) in sources {
            let signature = source.entry.data("sig")?;
            let (size, length) = validate_info(&source.info, &source.entry, &self.key)?;
            let hashes = source.info.data("pieces")?;
            let width = self.key.digest_size();
            let plaintext = self
                .key
                .encryption
                .as_ref()
                .map(|key| decrypt_piece_hashes(&source.info, key))
                .transpose()?;
            for (piece, present) in source.have.into_iter().enumerate() {
                if !present {
                    continue;
                }
                let start = piece * length;
                let amount = length.min(size - start);
                let digest = &hashes[piece * width..(piece + 1) * width];
                let mut verified = false;
                for file in source.stage.iter().chain(source.marker.iter()) {
                    if verified_range(
                        file,
                        start as u64,
                        amount,
                        piece,
                        digest,
                        (self.key.encryption.as_ref(), plaintext.as_deref()),
                    )?
                    .is_some()
                    {
                        verified = true;
                        break;
                    }
                }
                if !verified {
                    // These exact complete bytes failed the signed digest.
                    // Retain the signed metadata, all other complete ranges,
                    // and unverified prefixes for normal resume.
                    db.set_stage_len(state.id(), &path.join(&b'/'), signature, piece, 0)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn partial_progress(&self) -> Result<Vec<(Value, usize)>> {
        let index = self.index.lock().unwrap();
        self.partial_sources(&index)?
            .into_iter()
            .map(|(_, source)| {
                let have = source.have.iter().filter(|&&present| present).count();
                Ok((
                    self.key.logical(source.entry.field("main")?)?,
                    (have * 100 / source.have.len()).min(99),
                ))
            })
            .collect()
    }

    pub(crate) fn finish_cached<G>(&self, commit: impl Fn() -> Result<G>) -> Result<()> {
        let sources = {
            let index = self.index.lock().unwrap();
            self.partial_sources(&index)?
        };
        for (_, source) in sources {
            if source.have.iter().any(|&present| !present) {
                continue;
            }
            let Some(plan) = self.begin(&source.entry)? else {
                continue;
            };
            let Some(cache) = self.piece_store(&source.entry, plan.baseline())? else {
                continue;
            };
            cache.metadata(&source.entry, &source.info, &self.key)?;
            match self.finish(plan, source.info, &cache, &commit) {
                Ok(true) => cache.clear()?,
                Ok(false) => {}
                Err(error) if error.is::<crate::transfer::CachedPieceLost>() => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn partial_sources(&self, index: &Index) -> Result<Vec<(RelativePath, Partial)>> {
        if index.public.is_none() && self.key.advanced.is_none() {
            return Ok(Vec::new());
        }
        let state = self.stage_state()?;
        let Some(db) = state.open(false)? else {
            return Ok(Vec::new());
        };
        let opened = match self.stage_directory(false) {
            Ok(directory) => Some(directory),
            Err(error) if is_missing(&error) => None,
            Err(error) => return Err(error),
        };
        let mut sources = Vec::new();
        for row in db.partials(state.id())? {
            let mut entry = decode(&row.entry)?;
            if !super::verify_persisted_entry(&self.key, index.public.as_ref(), &entry)? {
                continue;
            }
            let path = entry_path(&entry, &self.key)?;
            ensure!(path.join(&b'/') == row.path, "stored partial path mismatch");
            if let Some(record) = index.entries.get(&path) {
                if record.entry.data("sig")? == entry.data("sig")?
                    || !super::newer(&entry, &record.entry, &self.key)?
                {
                    continue;
                }
            }
            let logical = self.key.logical(entry.field("main")?)?;
            let disk_path = read_path(logical.field("path")?)?;
            if let Some(bytes) = row.stamp {
                let expected = StoredFingerprint::decode(&bytes)?;
                let current = super::open_share_file(&self.root, &disk_path)
                    .ok()
                    .and_then(|file| file.metadata().ok())
                    .map(|meta| super::stamp(&meta))
                    .map(super::stored_index::encode_stamp)
                    .transpose()?
                    .as_deref()
                    .map(StoredFingerprint::decode)
                    .transpose()?;
                if current != Some(expected) {
                    continue;
                }
            }
            let stage = opened
                .as_ref()
                .map(|d| optional_file(d, &stage_name(&disk_path)))
                .transpose()?
                .flatten();
            let marker = self.stage_marker(&disk_path)?;
            if stage.is_none() && marker.is_none() {
                continue;
            }
            let info = decode(
                row.info
                    .as_deref()
                    .context("missing shared partial metadata")?,
            )?;
            let (size, length) = validate_info(&info, &entry, &self.key)?;
            let ranges = db.stage_ranges(state.id(), &row.path, entry.data("sig")?)?;
            let mut have = vec![false; size.div_ceil(length)];
            let mut candidates = stage
                .iter()
                .chain(marker.iter())
                .map(StageAvailability::new)
                .collect::<Result<Vec<_>>>()?;
            for (piece, recorded) in ranges {
                let Some(start) = piece.checked_mul(length).filter(|&offset| offset < size) else {
                    continue;
                };
                let amount = length.min(size - start);
                if recorded != amount {
                    continue;
                }
                for candidate in &mut candidates {
                    if candidate.may_contain(start as u64, (start + amount) as u64)? {
                        have[piece] = true;
                        break;
                    }
                }
            }
            let available = have.iter().filter(|&&present| present).count();
            if available == 0 {
                continue;
            }
            entry.put("have", crate::bencode::int(available));
            sources.push((
                path,
                Partial {
                    entry,
                    info,
                    stage,
                    marker,
                    have,
                },
            ));
        }
        Ok(sources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::{bytes, dict, int};
    use crate::crypto::path_value;
    use crate::transfer::{content_hash, make_info};
    use std::fs;

    fn signed_entry(
        key: &ShareKey,
        name: &RelativePath,
        info: &Value,
        size: usize,
        version: usize,
    ) -> Result<Value> {
        key.sign(dict([
            ("owner", bytes([1; 20])),
            ("path", path_value(name)),
            ("time", int(version)),
            ("otime", int(version)),
            ("type", int(1)),
            ("state", int(1)),
            ("size", int(size)),
            ("npieces", int(2)),
            ("perm", int(0o644)),
            ("hash", bytes(content_hash(info, key)?)),
        ]))
    }

    #[test]
    fn raw_encrypted_stage_keeps_prefix_and_separates_generation_writers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("share");
        fs::create_dir(&root)?;
        let cache = temp.path().join("cache");
        fs::create_dir(&cache)?;
        let alias = temp.path().join("cache-alias");
        std::os::unix::fs::symlink(&cache, &alias)?;
        let key = ShareKey::generate(Some(3), None)?;
        let data: Vec<_> = (0..32768 + 97).map(|i| ((i % 251) as u8) ^ 0x89).collect();
        let source = temp.path().join("source");
        fs::write(&source, &data)?;
        let source = File::open(source)?;
        let info = make_info(&source, super::super::stamp(&source.metadata()?), &key)?;
        let path = vec![b"folder".to_vec(), b"item".to_vec()];
        let old = signed_entry(&key, &path, &info, data.len(), 1)?;
        let newer = signed_entry(&key, &path, &info, data.len(), 2)?;
        let wire_path = entry_path(&old, &key)?.join(&b'/');
        let folder = Folder::new(
            root.clone(),
            key,
            alias.join("index"),
            [1; 20],
            false,
            super::super::Preferences::default(),
        )?;
        let key = &folder.key;
        let encryption = key.encryption.as_ref().context("missing encryption")?;
        let plaintext = decrypt_piece_hashes(&info, encryption)?;
        let mut wire = data.clone();
        crypt_piece(&mut wire[..32768], encryption, &plaintext[..20], 0, 0);
        crypt_piece(&mut wire[32768..], encryption, &plaintext[20..40], 32768, 0);
        let hashes = info.data("pieces")?;
        let raw = root.join(".sync").join(stage_name(&path));
        let sidecar = alias.join("index.stage.sqlite3");
        // Start from the minimal shared progress schema used by Python's
        // one-shot CLI, including a staged plaintext prefix for this digest.
        let python_state = rusqlite::Connection::open(&sidecar)?;
        python_state.pragma_update(None, "foreign_keys", false)?;
        let schema = include_str!("../daemon/storage_schema.sql")
            .split_once("-- BEGIN partial stage tables")
            .unwrap()
            .1
            .split_once("-- END partial stage tables")
            .unwrap()
            .0;
        python_state.execute_batch(schema)?;
        python_state.execute(
            "INSERT INTO partial_stage_progress VALUES ('cli',?1,?2,0,11)",
            rusqlite::params![wire_path, old.data("sig")?],
        )?;
        drop(python_state);
        let symlink_leaf = alias.join("symlink.stage.sqlite3");
        std::os::unix::fs::symlink(cache.join("index.stage.sqlite3"), &symlink_leaf)?;
        assert!(SqliteStore::open_cli_stage(&symlink_leaf, false).is_err());

        let first = folder.piece_store(&old, None)?.context("first stage")?;
        let second = folder.piece_store(&old, None)?.context("second stage")?;
        assert!(folder.piece_store(&newer, None)?.is_none());
        assert!(SqliteStore::open_cli_stage(&sidecar, false)?.is_none());
        first.file().write_all_at(&data[..11], 0)?;
        first.metadata(&old, &info, key)?;
        second.metadata(&old, &info, key)?;
        let left = first.claim(0)?.context("left writer")?;
        assert!(second.claim(0)?.is_none());
        let right = second.claim(1)?.context("right writer")?;

        second.put(1, &wire[32768..])?;
        assert!(first.get(0, 32768, &hashes[..20], key)?.is_none());
        assert_eq!(first.prefix(0, 32768)?, wire[..11]);
        first.append(0, 11, &wire[11..33])?;
        let on_disk = fs::read(&raw)?;
        assert_eq!(&on_disk[..33], &data[..33]);
        assert_eq!(&on_disk[32768..], &data[32768..]);

        drop((left, right, first, second));
        let restarted = folder.piece_store(&old, None)?.context("restarted stage")?;
        restarted.metadata(&old, &info, key)?;
        assert_eq!(restarted.prefix(0, 32768)?, wire[..33]);
        restarted.put(0, &wire[..32768])?;
        assert_eq!(fs::read(&raw)?, data);
        let raw_writer = fs::OpenOptions::new().write(true).open(&raw)?;
        raw_writer.write_all_at(&[data[0] ^ 1], 0)?;
        assert!(
            crate::transfer::assemble(&restarted, &old, &info, key, io::sink())
                .unwrap_err()
                .is::<crate::transfer::CachedPieceLost>()
        );
        assert_eq!(
            restarted
                .db()?
                .stage_len("cli", &wire_path, old.data("sig")?, 0)?,
            0
        );
        restarted.put(0, &wire[..32768])?;
        assert_eq!(fs::read(&raw)?, data);

        // Startup must authenticate the staged plaintext against the signed
        // encrypted metadata without discarding the other valid range.
        raw_writer.write_all_at(&[data[0] ^ 1], 0)?;
        drop(restarted);
        folder.revalidate_staged_pieces()?;
        let restarted = folder
            .piece_store(&old, None)?
            .context("revalidated stage")?;
        restarted.metadata(&old, &info, key)?;
        assert_eq!(
            restarted
                .db()?
                .stage_len("cli", &wire_path, old.data("sig")?, 0)?,
            0
        );
        assert_eq!(
            restarted
                .db()?
                .stage_len("cli", &wire_path, old.data("sig")?, 1)?,
            97
        );
        assert_eq!(
            restarted.get(1, 97, &hashes[20..40], key)?.as_deref(),
            Some(&wire[32768..])
        );
        restarted.put(0, &wire[..32768])?;
        assert_eq!(fs::read(&raw)?, data);
        let other = folder
            .piece_store(&old, None)?
            .context("other stage reader")?;
        other.metadata(&old, &info, key)?;
        restarted.clear()?;
        assert!(!raw.exists());
        assert!(other.put(1, &wire[32768..]).is_err());
        assert!(folder.piece_store(&newer, None)?.is_none());
        drop(other);

        let victim = root.join("victim");
        fs::write(&victim, b"do not modify")?;
        fs::hard_link(&victim, &raw)?;
        assert!(folder.piece_store(&newer, None).is_err());
        assert_eq!(fs::read(victim)?, b"do not modify");
        Ok(())
    }
}
