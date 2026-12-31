// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use data_encoding::BASE64;
use serde_json::{json, Value as Json};

use crate::bencode::{bytes, decode, dict, encode, Value};
use crate::crypto::{path_value, random, read_path, RelativePath};
use crate::daemon::sqlite_store::{ArchiveRow, SqliteStore};

use super::{
    display_path, missing_parent, now, stamp, visible_name, DirTempFile, EntryMeta, Folder,
    IgnoreRules, OpenDirectory, Stamp,
};

const INDEX: &[u8] = b".rustle-sync-versions";

#[derive(Debug)]
pub(crate) struct ArchiveDestinationExcluded;

impl std::fmt::Display for ArchiveDestinationExcluded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The destination is excluded from synchronization")
    }
}
impl std::error::Error for ArchiveDestinationExcluded {}

struct Item {
    id: String,
    path: RelativePath,
    stored: RelativePath,
    stamp: Stamp,
    original: Stamp,
    at: i64,
    reason: String,
    hash: Option<Vec<u8>>,
}

impl Item {
    fn load(index: &OpenDirectory, id: &str) -> Result<Self> {
        ensure!(
            id.len() == 32 && hex::decode(id).is_ok(),
            "invalid archive ID"
        );
        let mut raw = Vec::new();
        index
            .open_file(format!("{id}.meta").as_bytes())?
            .take(65537)
            .read_to_end(&mut raw)?;
        ensure!(raw.len() <= 65536, "archive record exceeds size limit");
        let value = decode(&raw)?;
        let path = read_path(value.field("path")?)?;
        ensure!(
            path.iter().all(|part| visible_name(part)),
            "invalid archived path"
        );
        Ok(Self {
            id: id.to_owned(),
            path,
            stored: read_path(value.field("stored")?)?,
            stamp: Stamp::parse(value.field("stamp")?)?,
            original: Stamp::parse(value.field("original")?)?,
            at: value.num("at")?,
            reason: std::str::from_utf8(value.data("reason")?)?.to_owned(),
            hash: value
                .get("hash")
                .map(Value::bytes)
                .transpose()?
                .map(<[u8]>::to_vec),
        })
    }

    fn save(&self, index: &OpenDirectory) -> Result<()> {
        let mut value = dict([
            ("path", path_value(&self.path)),
            ("stored", path_value(&self.stored)),
            ("stamp", self.stamp.value()),
            ("original", self.original.value()),
            ("at", Value::Int(self.at)),
            ("reason", bytes(&self.reason)),
        ]);
        if let Some(hash) = &self.hash {
            value.put("hash", bytes(hash));
        }
        index.save(format!("{}.meta", self.id).as_bytes(), &encode(&value))
    }

    fn path_on_disk(&self, root: &Path) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        let mut location = root.join(".sync").join("Archive");
        for part in &self.stored {
            location.push(std::ffi::OsStr::from_bytes(part));
        }
        location
    }
}

fn archive_root(root: &Path, create: bool) -> Result<OpenDirectory> {
    OpenDirectory::root(root)?
        .child(b".sync", create)?
        .child(b"Archive", create)
}

fn subdirectory(mut dir: OpenDirectory, parts: &[Vec<u8>], create: bool) -> Result<OpenDirectory> {
    for part in parts {
        dir = dir.child(part, create)?;
    }
    Ok(dir)
}

#[cfg(target_os = "macos")]
fn try_clone_temp(
    src_dir: &OpenDirectory,
    src_name: &[u8],
    dst_dir: &OpenDirectory,
    prefix: &str,
) -> Option<DirTempFile> {
    use rustix::fs::{self as unix, Mode, OFlags};
    use std::ffi::{CString, OsStr, OsString};
    use std::os::unix::io::AsRawFd;

    const CLONE_NOFOLLOW: u32 = 0x0001;
    extern "C" {
        fn clonefileat(
            src_dirfd: libc::c_int,
            src: *const libc::c_char,
            dst_dirfd: libc::c_int,
            dst: *const libc::c_char,
            flags: u32,
        ) -> libc::c_int;
    }

    let lease = super::staging::gate().enter().ok()?;
    let src_c = CString::new(src_name).ok()?;
    for _ in 0..16 {
        let name = OsString::from(format!("{prefix}{}.tmp", hex::encode(random::<12>())));
        let dst_c = CString::new(name.as_os_str().as_bytes()).ok()?;
        let rc = unsafe {
            clonefileat(
                src_dir.0.as_raw_fd(),
                src_c.as_ptr(),
                dst_dir.0.as_raw_fd(),
                dst_c.as_ptr(),
                CLONE_NOFOLLOW,
            )
        };
        if rc == 0 {
            let file = match unix::openat(
                &dst_dir.0,
                OsStr::from_bytes(name.as_os_str().as_bytes()),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => std::fs::File::from(fd),
                Err(_) => {
                    let _ = unix::unlinkat(
                        &dst_dir.0,
                        OsStr::from_bytes(name.as_os_str().as_bytes()),
                        unix::AtFlags::empty(),
                    );
                    return None;
                }
            };
            let _ = unix::fchmod(&file, Mode::from_bits_truncate(0o600));
            let dir = match dst_dir.0.try_clone() {
                Ok(dir) => dir.into(),
                Err(_) => {
                    let _ = unix::unlinkat(
                        &dst_dir.0,
                        OsStr::from_bytes(name.as_os_str().as_bytes()),
                        unix::AtFlags::empty(),
                    );
                    return None;
                }
            };
            return Some(DirTempFile {
                dir,
                name,
                file: Some(file),
                persisted: false,
                _staging: lease,
            });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            continue;
        }
        return None;
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn try_clone_temp(
    _src_dir: &OpenDirectory,
    _src_name: &[u8],
    _dst_dir: &OpenDirectory,
    _prefix: &str,
) -> Option<DirTempFile> {
    None
}

impl Folder {
    fn stored_items(&self) -> Result<Vec<Item>> {
        let p = self
            .stored
            .as_ref()
            .context("missing shared archive backend")?;
        let db = SqliteStore::open(&p.state)?;
        let mut items = Vec::new();
        for row in db.archives(&p.id, self.root.as_os_str().as_bytes())? {
            let path = read_path(&path_value(
                &row.path.split(|&b| b == b'/').map(<[u8]>::to_vec).collect(),
            ))?;
            let stored = read_path(&path_value(
                &row.stored
                    .split(|&b| b == b'/')
                    .map(<[u8]>::to_vec)
                    .collect(),
            ))?;
            ensure!(
                path.iter().all(|name| visible_name(name)),
                "invalid archived path"
            );
            let (name, parents) = stored.split_last().context("missing archived filename")?;
            let file = archive_root(&self.root, false)
                .and_then(|root| subdirectory(root, parents, false))
                .and_then(|dir| dir.open_file(name));
            let status = match file {
                Ok(file) => stamp(&file.metadata()?),
                Err(error) if missing_parent(&error) => continue,
                Err(error) => return Err(error),
            };
            if super::stored_index::encode_stamp(status)? != row.stamp {
                continue;
            }
            items.push(Item {
                id: row.id,
                path,
                stored,
                stamp: status,
                original: Stamp {
                    mode: row.mode,
                    ..status
                },
                at: row.archived_at.div_euclid(1_000_000_000),
                reason: row.reason,
                hash: Some(row.hash),
            });
        }
        Ok(items)
    }

    fn put_stored_archive(&self, file: &Item) -> Result<()> {
        let p = self
            .stored
            .as_ref()
            .context("missing shared archive backend")?;
        let at = UNIX_EPOCH.elapsed()?.as_nanos().try_into()?;
        let row = ArchiveRow {
            id: file.id.clone(),
            path: file.path.join(&b'/'),
            stored: file.stored.join(&b'/'),
            hash: file.hash.clone().context("missing archive digest")?,
            archived_at: at,
            mode: file.original.mode & 0o777,
            reason: file.reason.clone(),
            stamp: super::stored_index::encode_stamp(file.stamp)?,
        };
        SqliteStore::open(&p.state)?.put_archive(&p.id, self.root.as_os_str().as_bytes(), &row)
    }

    pub(super) fn archive_existing(
        &self,
        parent: &OpenDirectory,
        path: &RelativePath,
        expected: &EntryMeta,
        reason: &str,
    ) -> Result<()> {
        if self.key.kind == b'F' || !self.preferences().deletetotrash || !expected.is_file() {
            return Ok(());
        }
        let (name, parents) = path.split_last().context("missing archive path")?;
        let mut source = parent.open_file(name)?;
        let original = stamp(expected);
        ensure!(
            stamp(&source.metadata()?) == original,
            "file changed before archiving"
        );
        let archive = archive_root(&self.root, true)?;
        let index = archive.child(INDEX, true)?;
        let id = hex::encode(random::<16>());
        let target = subdirectory(archive, parents, true);
        let (target, mut stored, preferred) = match target {
            Ok(target) => (target, parents.to_vec(), name.clone()),
            Err(error) if missing_parent(&error) => (
                index.child(b"files", true)?,
                vec![INDEX.to_vec(), b"files".to_vec()],
                id.as_bytes().to_vec(),
            ),
            Err(error) => return Err(error),
        };
        let (temporary, hash) = if let Some(mut cloned) =
            try_clone_temp(parent, name, &target, ".rustle-sync-")
        {
            let hash = self.archive_digest(cloned.as_file_mut(), original.size, io::sink())?;
            (cloned, hash)
        } else {
            let mut temporary = target.create_temp(".rustle-sync-")?;
            let hash = self.archive_digest(&mut source, original.size, temporary.as_file_mut())?;
            (temporary, hash)
        };
        ensure!(
            stamp(&source.metadata()?) == original
                && parent.status(name)?.as_ref().map(stamp) == Some(original),
            "file changed during archiving"
        );
        temporary.as_file().sync_all()?;
        let (stored_name, archived) = match temporary.persist_noclobber(&target, &preferred) {
            Ok(file) => (preferred, file),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                let alternative = format!(".rustle-sync-{id}.version").into_bytes();
                let file = error.file.persist_noclobber(&target, &alternative)?;
                (alternative, file)
            }
            Err(error) => return Err(error.into()),
        };
        target.0.sync_all()?;
        stored.push(stored_name);
        let item = Item {
            id,
            path: path.clone(),
            stored,
            stamp: stamp(&archived.metadata()?),
            original,
            at: now(),
            reason: reason.to_owned(),
            hash: Some(hash),
        };
        let persisted = if self.stored.is_some() {
            self.put_stored_archive(&item)
        } else {
            item.save(&index)
        };
        if let Err(error) = persisted {
            if let Some(name) = item.stored.last() {
                let _ = target.remove_file(name);
            }
            return Err(error);
        }
        Ok(())
    }

    fn archive_digest(
        &self,
        mut source: impl Read,
        size: u64,
        mut output: impl Write,
    ) -> Result<Vec<u8>> {
        let size = usize::try_from(size)?;
        let length = crate::transfer::piece_length(size);
        let mut part = vec![0; length.min(size)];
        let mut piece_hashes = Vec::new();
        for offset in (0..size).step_by(length) {
            let bytes = &mut part[..length.min(size - offset)];
            source.read_exact(bytes)?;
            output.write_all(bytes)?;
            piece_hashes.extend(self.key.hash(bytes));
        }
        Ok(self.key.hash(&piece_hashes))
    }

    pub(crate) fn archives(&self, filter: Option<&RelativePath>) -> Result<Vec<Json>> {
        let archive = match archive_root(&self.root, false) {
            Ok(archive) => archive,
            Err(error) if missing_parent(&error) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let records = if self.stored.is_some() {
            self.import_legacy_archive(&archive, None)?;
            self.stored_items()?
        } else {
            let index = archive.child(INDEX, true)?;
            self.import_legacy_archive(&archive, Some(&index))?;
            let mut records = Vec::new();
            for name in index.read_dir()? {
                if let Some(id) = std::str::from_utf8(&name)
                    .ok()
                    .and_then(|name| name.strip_suffix(".meta"))
                {
                    records.push(Item::load(&index, id)?);
                }
            }
            records
        };
        let mut items = Vec::new();
        for item in records {
            if filter.is_some_and(|filter| *filter != item.path) {
                continue;
            }
            let (name, parents) = item
                .stored
                .split_last()
                .context("missing archived filename")?;
            let source = subdirectory(archive_root(&self.root, false)?, parents, false)
                .and_then(|dir| dir.open_file(name));
            if let Ok(mut source) = source {
                if stamp(&source.metadata()?) != item.stamp {
                    continue;
                }
                let hash = item.hash.clone().map_or_else(
                    || self.archive_digest(&mut source, item.stamp.size, io::sink()),
                    Ok,
                )?;
                if stamp(&source.metadata()?) != item.stamp {
                    continue;
                }
                let archive_path = item.path_on_disk(&self.root);
                items.push(json!({
                    "id": item.id, "path": display_path(item.path), "archive_path": archive_path,
                    "size": item.stamp.size, "reason": item.reason, "archived_at": item.at, "hash": BASE64.encode(&hash),
                }));
            }
        }
        items.sort_unstable_by_key(|item| {
            std::cmp::Reverse(item["archived_at"].as_i64().unwrap_or_default())
        });
        Ok(items)
    }

    fn import_legacy_archive(
        &self,
        root: &OpenDirectory,
        destination: Option<&OpenDirectory>,
    ) -> Result<()> {
        const IMPORTED: &[u8] = b"legacy-imported";
        // Serialize imports against archive creation and retention. Reuse the
        // Python v1 marker and *all* indexed paths, including stale rows: a
        // restart/implementation handoff cannot relabel a managed copy as legacy.
        let records = self.index.lock().unwrap();
        let root_bytes = self.root.as_os_str().as_bytes();
        let mut backend = self
            .stored
            .as_ref()
            .map(|p| {
                let db = SqliteStore::open(&p.state)?;
                let marker = format!("archive-index:{}:{}", p.id, hex::encode(root_bytes));
                Ok::<_, anyhow::Error>((p, db, marker))
            })
            .transpose()?;
        let mut stored = BTreeSet::new();
        if let Some((p, db, marker)) = &backend {
            if db.setting::<bool>(marker)?.unwrap_or(false) {
                return Ok(());
            }
            for row in db.archives(&p.id, root_bytes)? {
                stored.insert(
                    row.stored
                        .split(|&b| b == b'/')
                        .map(<[u8]>::to_vec)
                        .collect(),
                );
            }
        } else {
            let destination = destination.context("missing archive index")?;
            if destination.status(IMPORTED)?.is_some() {
                return Ok(());
            }
            for name in destination.read_dir()? {
                if let Some(id) = std::str::from_utf8(&name)
                    .ok()
                    .and_then(|name| name.strip_suffix(".meta"))
                {
                    stored.insert(Item::load(destination, id)?.stored);
                }
            }
        }
        let known = records
            .entries
            .values()
            .map(|record| {
                read_path(
                    self.key
                        .logical(record.entry.field("main")?)?
                        .field("path")?,
                )
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let mut unvisited = vec![RelativePath::new()];
        while let Some(parent) = unvisited.pop() {
            let directory = if parent.is_empty() {
                None
            } else {
                Some(subdirectory(
                    archive_root(&self.root, false)?,
                    &parent,
                    false,
                )?)
            };
            let dir = directory.as_ref().unwrap_or(root);
            for name in dir.read_dir()? {
                let name = name.as_slice();
                if !visible_name(name) {
                    continue;
                }
                let mut path = parent.clone();
                path.push(name.to_vec());
                let Some(kind) = dir.status(name)? else {
                    continue;
                };
                if kind.is_dir() && path.len() < 32 {
                    unvisited.push(path);
                } else if kind.is_file() && !stored.contains(&path) {
                    let mut archive = dir.open_file(name)?;
                    let snapshot = stamp(&archive.metadata()?);
                    let hash = self.archive_digest(&mut archive, snapshot.size, io::sink())?;
                    if stamp(&archive.metadata()?) != snapshot
                        || dir.status(name)?.as_ref().map(stamp) != Some(snapshot)
                    {
                        continue;
                    }
                    let live = if !known.contains(&path) {
                        legacy_name(name)
                            .and_then(|name| {
                                let mut candidate = parent.clone();
                                candidate.push(name.to_vec());
                                (known.contains(&candidate)
                                    || dir.status(name).ok().flatten().is_some())
                                .then_some(candidate)
                            })
                            .unwrap_or_else(|| path.clone())
                    } else {
                        path.clone()
                    };
                    let item = Item {
                        id: hex::encode(random::<16>()),
                        path: live,
                        stored: path,
                        stamp: snapshot,
                        original: snapshot,
                        at: now(),
                        reason: "legacy".into(),
                        hash: Some(hash),
                    };
                    if backend.is_some() {
                        self.put_stored_archive(&item)?;
                    } else {
                        item.save(destination.context("missing archive index")?)?;
                    }
                }
            }
        }
        if let Some((_, db, marker)) = &mut backend {
            db.put_settings(&[(marker.as_str(), true)])
        } else {
            destination
                .context("missing archive index")?
                .save(IMPORTED, b"1")
        }
    }

    pub(crate) fn expire_archive(&self, days: u64) -> Result<()> {
        let age = i64::try_from(days)?.saturating_mul(86400);
        let cutoff = now().saturating_sub(age);
        if age == 0 || cutoff <= 0 || self.key.kind == b'F' {
            return Ok(());
        }
        let _guard = self.index.lock().unwrap();
        if let Some(p) = &self.stored {
            let db = SqliteStore::open(&p.state)?;
            for item in self
                .stored_items()?
                .into_iter()
                .filter(|item| item.reason != "legacy" && item.at < cutoff)
            {
                let (file, parents) = item
                    .stored
                    .split_last()
                    .context("missing archived filename")?;
                let dir = subdirectory(archive_root(&self.root, false)?, parents, false)?;
                if dir.status(file)?.as_ref().map(stamp) == Some(item.stamp) {
                    dir.remove_file(file)?;
                    db.delete_archive(&p.id, self.root.as_os_str().as_bytes(), &item.id)?;
                }
            }
            return Ok(());
        }
        let archive = match archive_root(&self.root, false) {
            Ok(archive) => archive,
            Err(error) if missing_parent(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        let index = match archive.child(INDEX, false) {
            Ok(index) => index,
            Err(error) if missing_parent(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        for name in index.read_dir()? {
            let Some(id) = std::str::from_utf8(&name)
                .ok()
                .and_then(|name| name.strip_suffix(".meta"))
            else {
                continue;
            };
            let item = Item::load(&index, id)?;
            if item.reason == "legacy" || item.at >= cutoff {
                continue;
            }
            let (file, parents) = item
                .stored
                .split_last()
                .context("missing archived filename")?;
            let dir = subdirectory(archive_root(&self.root, false)?, parents, false);
            match dir {
                Ok(dir) => {
                    if dir.status(file)?.as_ref().map(stamp) != Some(item.stamp) {
                        continue;
                    }
                    dir.remove_file(file)?;
                    index.remove_file(&name)?;
                }
                Err(error) if missing_parent(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(crate) fn restore(&self, id: &str, replace: bool) -> Result<String> {
        ensure!(
            self.key.can_write(),
            "archive restore requires a writable share"
        );
        let index_lock = self.index.lock().unwrap();
        let archive = archive_root(&self.root, false)?;
        let item = if self.stored.is_some() {
            self.stored_items()?
                .into_iter()
                .find(|item| item.id == id)
                .context("archive version not found")?
        } else {
            Item::load(&archive.child(INDEX, false)?, id)?
        };
        let (file, parents) = item
            .stored
            .split_last()
            .context("missing archived filename")?;
        let mut source = subdirectory(archive, parents, false)?.open_file(file)?;
        ensure!(
            stamp(&source.metadata()?) == item.stamp,
            "archived file changed"
        );
        // Check the same current rules used by scanning and receiving, before
        // creating destination parents or a temporary file.
        let root = OpenDirectory::root(&self.root)?;
        if IgnoreRules::read(&root)?.excludes(&item.path) {
            return Err(ArchiveDestinationExcluded.into());
        }
        let (parent, name) = self.parent(&item.path, true)?;
        let initial = parent.status(name)?;
        ensure!(
            initial
                .as_ref()
                .is_none_or(|status| replace && status.is_file()),
            "restore destination already exists"
        );
        let mut temporary = parent.create_temp(".rustle-sync-")?;
        io::copy(&mut source, temporary.as_file_mut())?;
        ensure!(
            stamp(&source.metadata()?) == item.stamp,
            "archived file changed during restore"
        );
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(item.original.mode & 0o777))?;
        let modified = UNIX_EPOCH
            .checked_add(Duration::from_secs(item.original.mtime.max(0) as u64))
            .context("archive time is out of range")?;
        temporary
            .as_file()
            .set_times(fs::FileTimes::new().set_modified(modified))?;
        temporary.as_file().sync_all()?;
        ensure!(
            parent.status(name)?.as_ref().map(stamp) == initial.as_ref().map(stamp),
            "restore destination changed"
        );
        if let Some(status) = initial {
            self.archive_existing(&parent, &item.path, &status, "restore")?;
            temporary.persist(&parent, name)?;
        } else {
            temporary.persist_noclobber(&parent, name)?;
        }
        drop(index_lock);
        self.scan()?;
        Ok(display_path(item.path))
    }
}

fn legacy_name(name: &[u8]) -> Option<&[u8]> {
    let (prefix, file) = name.split_at_checked(20)?;
    let (timestamp, separator) = prefix
        .split_last()
        .map(|(separator, timestamp)| (timestamp, separator))?;
    if *separator != b'-' || !timestamp.iter().all(u8::is_ascii_digit) || !visible_name(file) {
        return None;
    }
    let nanos = std::str::from_utf8(timestamp).ok()?.parse::<u64>().ok()?;
    (nanos >= 1_000_000_000_000_000_000 && nanos / 1_000_000_000 <= now() as u64).then_some(file)
}
