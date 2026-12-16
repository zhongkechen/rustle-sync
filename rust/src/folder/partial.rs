// SPDX-License-Identifier: MPL-2.0

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{ensure, Context, Result};

use crate::bencode::{decode, dict, encode, Value, MAX_RECORD};
use crate::crypto::ShareKey;
use crate::daemon::sqlite_store::{FileRow, SqliteStore, StoredFingerprint};
use crate::transfer::validate_info;

use super::{entry_path, save, Folder, Index};

const RECORD: &str = "version";
const LOCK: &str = "active.lock";

static INFLIGHT_PIECES: OnceLock<Mutex<HashSet<(PathBuf, usize)>>> = OnceLock::new();

pub(crate) enum PieceClaim {
    Memory(PathBuf, usize),
    File(#[allow(dead_code)] File),
}

impl Drop for PieceClaim {
    fn drop(&mut self) {
        if let Self::Memory(directory, index) = self {
            if let Some(inflight) = INFLIGHT_PIECES.get() {
                let mut guard = inflight.lock().unwrap();
                guard.remove(&(directory.clone(), *index));
            }
        }
    }
}

fn sync_piece(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // On macOS, File::sync_data() invokes F_FULLFSYNC, which stalls
        // piece-by-piece downloads; POSIX fsync matches Python's os.fsync().
        if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_data()
    }
}

pub(crate) struct Pieces {
    directory: PathBuf,
    _lease: File,
    stored: Option<(super::StoredIndex, Option<super::Stamp>)>,
}

pub(super) struct Partial {
    pub(super) entry: Value,
    pub(super) info: Value,
    pub(super) directory: PathBuf,
    pub(super) have: Vec<bool>,
}

impl Pieces {
    pub(crate) fn metadata(&self, entry: &Value, info: &Value) -> Result<()> {
        if let Some((stored, baseline)) = &self.stored {
            let row = FileRow {
                path: crate::crypto::read_path(entry.field("main")?.field("path")?)?.join(&b'/'),
                entry: encode(entry),
                info: Some(encode(info)),
                stamp: baseline
                    .map(super::stored_index::encode_stamp)
                    .transpose()?,
            };
            return SqliteStore::open(&stored.state)?.put_partial(&stored.id, &row);
        }
        let record = encode(&dict([("entry", entry.clone()), ("info", info.clone())]));
        let path = self.directory.join(RECORD);
        if fs::read(&path).ok().as_deref() != Some(&record) {
            save(&path, &record)?;
        }
        Ok(())
    }

    fn path(&self, index: usize) -> PathBuf {
        self.directory.join(if self.stored.is_some() {
            index.to_string()
        } else {
            format!("{index:08x}")
        })
    }

    pub(crate) fn get(
        &self,
        index: usize,
        size: usize,
        digest: &[u8],
        key: &ShareKey,
    ) -> Result<Option<Vec<u8>>> {
        let file = match File::open(self.path(index)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if file.metadata()?.len() != size as u64 {
            return Ok(None);
        }
        let mut bytes = Vec::with_capacity(size);
        file.take((size + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() == size && key.hash(&bytes) == digest {
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn put(&self, index: usize, bytes: &[u8]) -> Result<()> {
        let mut temporary = tempfile::NamedTempFile::new_in(&self.directory)?;
        temporary.write_all(bytes)?;
        sync_piece(temporary.as_file())?;
        temporary.persist(self.path(index))?;
        Ok(())
    }

    fn partial(&self, index: usize) -> PathBuf {
        self.path(index).with_extension("partial")
    }

    pub(crate) fn prefix(&self, index: usize, limit: usize) -> Result<Vec<u8>> {
        let path = self.partial(index);
        match File::open(&path) {
            Ok(file) if file.metadata()?.len() <= limit as u64 => {
                let mut data = Vec::new();
                file.take(limit as u64).read_to_end(&mut data)?;
                Ok(data)
            }
            Ok(_) => {
                self.clear_prefix(index)?;
                Ok(Vec::new())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn append(&self, index: usize, offset: usize, data: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(self.partial(index))?;
        ensure!(
            file.metadata()?.len() == offset as u64,
            "cached piece prefix changed"
        );
        file.write_all(data)?;
        Ok(())
    }

    pub(crate) fn clear_prefix(&self, index: usize) -> Result<()> {
        match fs::remove_file(self.partial(index)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn claim(&self, index: usize) -> Result<Option<PieceClaim>> {
        if self.stored.is_some() {
            let inflight = INFLIGHT_PIECES.get_or_init(|| Mutex::new(HashSet::new()));
            let mut guard = inflight.lock().unwrap();
            let key = (self.directory.clone(), index);
            if guard.insert(key) {
                return Ok(Some(PieceClaim::Memory(self.directory.clone(), index)));
            }
            return Ok(None);
        }
        let lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .mode(0o600)
            .write(true)
            .open(self.directory.join(format!("{index:08x}.lock")))?;
        match fs2::FileExt::try_lock_exclusive(&lease) {
            Ok(()) => Ok(Some(PieceClaim::File(lease))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn clear(self) -> Result<()> {
        match fs2::FileExt::try_lock_exclusive(&self._lease) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        // Keep the lease inode while clearing the version. Another transfer
        // may already have its file open while trying to acquire the lease.
        for file in fs::read_dir(&self.directory)? {
            let file = file?;
            if file.file_name() != LOCK {
                fs::remove_file(file.path())?;
            }
        }
        Ok(())
    }
}

impl Folder {
    fn partial_root(&self) -> Result<PathBuf> {
        if let Some(portable) = &self.stored {
            return Ok(portable.state.join("pieces").join(&portable.id));
        }
        let storage = self
            .cli_cache
            .as_deref()
            .context("missing one-shot index path")?;
        let stem = storage.file_name().context("missing folder index name")?;
        let mut name = stem.to_os_string();
        name.push(".pieces");
        Ok(storage.with_file_name(name))
    }

    pub(crate) fn piece_store(
        &self,
        entry: &Value,
        initial: Option<super::Stamp>,
    ) -> Result<Option<Pieces>> {
        let directory = self.partial_root()?.join(hex::encode(entry.data("sig")?));
        if self.stored.is_some() {
            for path in [self.partial_root()?, directory.clone()] {
                if let Ok(meta) = fs::symlink_metadata(path) {
                    ensure!(meta.is_dir(), "incompatible shared piece directory");
                }
            }
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .mode(0o600)
            .write(true)
            .open(directory.join(LOCK))?;
        match fs2::FileExt::try_lock_shared(&lease) {
            Ok(()) => Ok(Some(Pieces {
                directory,
                _lease: lease,
                stored: self.stored.clone().map(|db| (db, initial)),
            })),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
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

    pub(crate) fn finish_cached(&self) -> Result<()> {
        let sources = {
            let index = self.index.lock().unwrap();
            self.partial_sources(&index)?
        };
        for (_, source) in sources {
            if source.have.iter().any(|present| !present) {
                continue;
            }
            let Some(plan) = self.begin(&source.entry)? else {
                continue;
            };
            let Some(cache) = self.piece_store(&source.entry, plan.baseline())? else {
                continue;
            };
            self.finish(plan, source.info, &cache)?;
            cache.clear()?;
        }
        Ok(())
    }

    pub(super) fn partial_sources(
        &self,
        index: &Index,
    ) -> Result<Vec<(crate::crypto::RelativePath, Partial)>> {
        if let Some(portable) = &self.stored {
            let mut sources = Vec::new();
            let db = SqliteStore::open(&portable.state)?;
            if index.public.is_none() {
                return Ok(sources);
            }
            for row in db.partials(&portable.id)? {
                let mut entry = decode(&row.entry)?;
                self.key.verify_entry(index.public.as_ref(), &entry)?;
                let path = entry_path(&entry, &self.key)?;
                ensure!(path.join(&b'/') == row.path, "stored partial path mismatch");
                if let Some(record) = index.entries.get(&path) {
                    if !super::newer(&entry, &record.entry, &self.key)? {
                        continue;
                    }
                }
                if let Some(bytes) = row.stamp {
                    let expected = StoredFingerprint::decode(&bytes)?;
                    let logical = self.key.logical(entry.field("main")?)?;
                    let disk_path = crate::crypto::read_path(logical.field("path")?)?;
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
                let info = decode(
                    row.info
                        .as_deref()
                        .context("missing shared partial metadata")?,
                )?;
                let (size, length) = validate_info(&info, &entry, &self.key)?;
                let directory = self.partial_root()?.join(hex::encode(entry.data("sig")?));
                let have = find_parts(&directory, size, length, 10)?;
                if have.is_empty() {
                    continue;
                }
                entry.put(
                    "have",
                    crate::bencode::int(have.iter().filter(|&&p| p).count()),
                );
                sources.push((
                    path,
                    Partial {
                        entry,
                        info,
                        directory,
                        have,
                    },
                ));
            }
            return Ok(sources);
        }
        let slots = match fs::read_dir(self.partial_root()?) {
            Ok(slots) => slots,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let public = index.public;
        if public.is_none() && self.key.advanced.is_none() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for slot in slots {
            let slot = slot?;
            if !slot.file_type()?.is_dir() {
                continue;
            }
            let record = slot.path().join(RECORD);
            let file = match File::open(&record) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let mut bytes = Vec::new();
            file.take((2 * MAX_RECORD) as u64).read_to_end(&mut bytes)?;
            let value = decode(&bytes)?;
            let mut entry = value.field("entry")?.clone();
            let info = value.field("info")?.clone();
            if self.key.verify_entry(public.as_ref(), &entry).is_err() {
                continue;
            }
            let path = entry_path(&entry, &self.key)?;
            if let Some(record) = index.entries.get(&path) {
                if record.entry.data("sig")? == entry.data("sig")?
                    || !super::newer(&entry, &record.entry, &self.key)?
                {
                    continue;
                }
            }
            let (size, length) = validate_info(&info, &entry, &self.key)?;
            let count = size.div_ceil(length);
            ensure!(count != 0, "empty partial index");
            let directory = slot.path();
            let have = find_parts(&directory, size, length, 16)?;
            entry.put(
                "have",
                crate::bencode::int(have.iter().filter(|&&present| present).count()),
            );
            entries.push((
                path,
                Partial {
                    entry,
                    info,
                    directory,
                    have,
                },
            ));
        }
        Ok(entries)
    }
}

fn find_parts(directory: &Path, size: usize, length: usize, radix: u32) -> Result<Vec<bool>> {
    let mut verified = vec![false; size.div_ceil(length)];
    let contents = match fs::read_dir(directory) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(verified),
        Err(error) => return Err(error.into()),
    };
    for part in contents {
        let part = part?;
        let name = part.file_name();
        let Some(number) = name
            .to_str()
            .and_then(|name| usize::from_str_radix(name, radix).ok())
        else {
            continue;
        };
        let Some(start) = number.checked_mul(length).filter(|start| *start < size) else {
            continue;
        };
        let expected = length.min(size - start) as u64;
        match part.metadata() {
            Ok(status) if status.is_file() && status.len() == expected => verified[number] = true,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(verified)
}
