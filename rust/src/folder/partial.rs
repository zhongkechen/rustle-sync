// SPDX-License-Identifier: MPL-2.0

use rustix::fs::{self as unix, Mode, OFlags};
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use anyhow::{ensure, Context, Result};

use crate::bencode::{decode, dict, encode, Value, MAX_RECORD};
use crate::crypto::ShareKey;
use crate::daemon::sqlite_store::{FileRow, SqliteStore, StoredFingerprint};
use crate::transfer::validate_info;

use super::{entry_path, Folder, Index, OpenDirectory};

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
    opened: OpenDirectory,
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
        let mut existing = Vec::new();
        if let Ok(current) = self.opened.open_file(RECORD.as_bytes()) {
            current
                .take((record.len() + 1) as u64)
                .read_to_end(&mut existing)?;
        }
        if existing != record {
            self.opened.save(RECORD.as_bytes(), &record)?;
        }
        Ok(())
    }

    fn name(&self, index: usize) -> String {
        if self.stored.is_some() {
            index.to_string()
        } else {
            format!("{index:08x}")
        }
    }

    pub(crate) fn get(
        &self,
        index: usize,
        size: usize,
        digest: &[u8],
        key: &ShareKey,
    ) -> Result<Option<Vec<u8>>> {
        read_piece(&self.opened, self.name(index).as_bytes(), size, digest, key)
    }

    pub(crate) fn put(&self, index: usize, bytes: &[u8]) -> Result<()> {
        put_piece(&self.opened, self.name(index).as_bytes(), bytes)
    }

    fn partial(&self, index: usize) -> String {
        format!("{}.partial", self.name(index))
    }

    pub(crate) fn prefix(&self, index: usize, limit: usize) -> Result<Vec<u8>> {
        let name = self.partial(index);
        match self.opened.open_file(name.as_bytes()) {
            Ok(file) if file.metadata()?.len() <= limit as u64 => {
                let mut data = Vec::new();
                file.take(limit as u64).read_to_end(&mut data)?;
                Ok(data)
            }
            Ok(_) => {
                self.clear_prefix(index)?;
                Ok(Vec::new())
            }
            Err(error) if is_missing(&error) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn append(&self, index: usize, offset: usize, data: &[u8]) -> Result<()> {
        let mut file = open_cache_file(&self.opened, &self.partial(index), OFlags::APPEND)?;
        ensure!(
            file.metadata()?.len() == offset as u64,
            "cached piece prefix changed"
        );
        file.write_all(data)?;
        Ok(())
    }

    pub(crate) fn clear_prefix(&self, index: usize) -> Result<()> {
        match self.opened.remove_file(self.partial(index).as_bytes()) {
            Ok(()) => Ok(()),
            Err(error) if is_missing(&error) => Ok(()),
            Err(error) => Err(error),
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
        let lease = open_cache_file(&self.opened, &format!("{index:08x}.lock"), OFlags::empty())?;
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
        for name in self.opened.read_dir()? {
            if name != LOCK.as_bytes() {
                self.opened.remove_file(&name)?;
            }
        }
        Ok(())
    }
}

fn is_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
}

fn open_cache_file(directory: &OpenDirectory, name: &str, flags: OFlags) -> Result<File> {
    let file = File::from(unix::openat(
        &directory.0,
        name,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC
            | flags,
        Mode::from_bits_truncate(0o600),
    )?);
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular piece cache file"
    );
    Ok(file)
}

fn read_piece(
    directory: &OpenDirectory,
    name: &[u8],
    size: usize,
    digest: &[u8],
    key: &ShareKey,
) -> Result<Option<Vec<u8>>> {
    let file = match directory.open_file(name) {
        Ok(file) => file,
        Err(error) if is_missing(&error) => return Ok(None),
        Err(error) => return Err(error),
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

fn put_piece(directory: &OpenDirectory, name: &[u8], bytes: &[u8]) -> Result<()> {
    let mut temporary = directory.create_temp(".rustle-sync-")?;
    temporary.write_all(bytes)?;
    sync_piece(temporary.as_file())?;
    temporary.persist(directory, name)?;
    Ok(())
}

impl Folder {
    fn partial_root(&self) -> Result<PathBuf> {
        if self.stored.is_some() {
            return Ok(self.root.join(".sync").join("Parts"));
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
        self.piece_store_at(entry, initial, false)
    }

    pub(crate) fn import_piece_store(
        &self,
        entry: &Value,
        initial: Option<super::Stamp>,
    ) -> Result<Option<Pieces>> {
        self.piece_store_at(entry, initial, true)
    }

    fn piece_store_at(
        &self,
        entry: &Value,
        initial: Option<super::Stamp>,
        import: bool,
    ) -> Result<Option<Pieces>> {
        let version = hex::encode(entry.data("sig")?);
        let (directory, opened) = match &self.stored {
            Some(stored) if import => {
                let base = private_child(&OpenDirectory::root(&stored.state)?, b"pieces", true)?;
                let folder = private_child(&base, stored.id.as_bytes(), true)?;
                let opened = private_child(&folder, version.as_bytes(), true)?;
                (
                    stored.state.join("pieces").join(&stored.id).join(&version),
                    opened,
                )
            }
            Some(_) => (
                self.partial_root()?.join(&version),
                self.open_shared_pieces(&version, true)?,
            ),
            None => {
                let directory = self.partial_root()?.join(&version);
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&directory)?;
                let opened = OpenDirectory::root(&directory)?;
                (directory, opened)
            }
        };
        let lease = open_cache_file(&opened, LOCK, OFlags::empty())?;
        match fs2::FileExt::try_lock_shared(&lease) {
            Ok(()) => Ok(Some(Pieces {
                directory,
                opened,
                _lease: lease,
                stored: self.stored.clone().map(|db| (db, initial)),
            })),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn open_shared_pieces(&self, version: &str, create: bool) -> Result<OpenDirectory> {
        let root = OpenDirectory::root(&self.root)?;
        let sync = root.child(b".sync", create)?;
        let parts = private_child(&sync, b"Parts", create)?;
        private_child(&parts, version.as_bytes(), create)
    }

    fn restore_piece_cache(
        &self,
        portable: &super::StoredIndex,
        version: &str,
        info: &Value,
        size: usize,
        length: usize,
    ) -> Result<Option<OpenDirectory>> {
        let mut opened = match self.open_shared_pieces(version, false) {
            Ok(directory) => Some(directory),
            Err(error) if is_missing(&error) => None,
            Err(error) => return Err(error),
        };
        // Old runtime and offline import bundles are read-only sources.
        let legacy = OpenDirectory::root(&portable.state)
            .and_then(|directory| directory.child(b"pieces", false))
            .and_then(|directory| private_child(&directory, portable.id.as_bytes(), false))
            .and_then(|directory| directory.child(version.as_bytes(), false));
        if let Ok(legacy) = legacy {
            let width = self.key.digest_size();
            let hashes = info.data("pieces")?;
            for name in legacy.read_dir()? {
                let Some(number) = piece_number(&name, 10) else {
                    continue;
                };
                let Some(start) = number.checked_mul(length).filter(|&start| start < size) else {
                    continue;
                };
                let expected = length.min(size - start);
                if let Some(current) = &opened {
                    if current.status(&name)?.is_some() {
                        continue;
                    }
                }
                let digest = &hashes[number * width..(number + 1) * width];
                if let Ok(Some(data)) = read_piece(&legacy, &name, expected, digest, &self.key) {
                    if opened.is_none() {
                        opened = Some(self.open_shared_pieces(version, true)?);
                    }
                    put_piece(opened.as_ref().expect("opened on demand"), &name, &data)?;
                }
            }
        }
        Ok(opened)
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
                let version = hex::encode(entry.data("sig")?);
                let Some(directory) =
                    self.restore_piece_cache(portable, &version, &info, size, length)?
                else {
                    continue;
                };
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
                        directory: self.partial_root()?.join(&version),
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
            let have = find_parts(&OpenDirectory::root(&directory)?, size, length, 16)?;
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

fn private_child(parent: &OpenDirectory, name: &[u8], create: bool) -> Result<OpenDirectory> {
    ensure!(
        super::safe_component(name),
        "invalid piece cache directory name"
    );
    if create {
        parent.reserve_private_child(name)?;
    }
    parent.child(name, false)
}

fn piece_number(name: &[u8], radix: u32) -> Option<usize> {
    let name = std::str::from_utf8(name).ok()?;
    let number = usize::from_str_radix(name, radix).ok()?;
    let canonical = if radix == 10 {
        number.to_string()
    } else {
        format!("{number:08x}")
    };
    (name == canonical).then_some(number)
}

fn find_parts(
    directory: &OpenDirectory,
    size: usize,
    length: usize,
    radix: u32,
) -> Result<Vec<bool>> {
    let mut verified = vec![false; size.div_ceil(length)];
    for name in directory.read_dir()? {
        let Some(number) = piece_number(&name, radix) else {
            continue;
        };
        let Some(start) = number.checked_mul(length).filter(|start| *start < size) else {
            continue;
        };
        let expected = length.min(size - start) as u64;
        if directory
            .status(&name)?
            .is_some_and(|status| status.is_file() && status.len() == expected)
        {
            verified[number] = true;
        }
    }
    Ok(verified)
}

#[test]
fn share_local_piece_store_keeps_import_bundle_read_only() -> Result<()> {
    use crate::bencode::{bytes, dict};
    use crate::crypto::random;

    let root = tempfile::tempdir()?;
    let storage = tempfile::tempdir()?;
    let db = rusqlite::Connection::open(storage.path().join("rustle-sync.sqlite3"))?;
    db.execute_batch(include_str!("../daemon/storage_schema.sql"))?;
    db.execute("INSERT INTO folders VALUES ('7', '{}')", [])?;
    let key = ShareKey::generate(Some(2), None)?;
    let folder = Folder::new_stored(
        root.path().to_path_buf(),
        key,
        random(),
        false,
        super::Preferences::default(),
        super::StoredIndex {
            state: storage.path().to_path_buf(),
            id: "7".into(),
        },
    )?;
    let entry = dict([("sig", bytes(&[3u8; 64]))]);
    let signature = hex::encode([3u8; 64]);
    let import = folder
        .import_piece_store(&entry, None)?
        .context("missing import store")?;
    import.put(0, b"first")?;
    import.put(1, b"wrong")?;
    import.append(1, 0, b"prefix")?;
    assert!(!root.path().join(".sync").exists());
    let mut hashes = folder.key.hash(b"first");
    hashes.extend(folder.key.hash(b"next!"));
    let legacy = storage.path().join("pieces/7").join(&signature);
    let parts = root.path().join(".sync/Parts").join(&signature);
    let opened = folder
        .restore_piece_cache(
            folder.stored.as_ref().unwrap(),
            &signature,
            &dict([("pieces", bytes(&hashes))]),
            10,
            5,
        )?
        .context("missing restored store")?;
    assert_eq!(find_parts(&opened, 10, 5, 10)?, vec![true, false]);
    assert_eq!(fs::read(parts.join("0"))?, b"first");
    assert!(!parts.join("1").exists());
    assert!(!parts.join("1.partial").exists());
    let live = folder
        .piece_store(&entry, None)?
        .context("missing live store")?;
    live.put(1, b"next!")?;
    assert_eq!(fs::read(parts.join("1"))?, b"next!");
    assert_eq!(fs::read(legacy.join("1"))?, b"wrong");
    Ok(())
}
