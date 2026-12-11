// SPDX-License-Identifier: MPL-2.0

//! Offline restoration from a stopped ciphertext replica.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{self as unix, RenameFlags, CWD};

use crate::bencode::{dict, Value};
use crate::crypto::{
    crypt_piece, decrypt_piece_hashes, read_path, safe_link, sha1, RelativePath, ShareKey,
};
use crate::daemon::replica_index;
use crate::folder::{open_share_file, read_replica_entries, visible_name};
use crate::transfer::validate_info;

pub(crate) mod database;

pub(super) struct ReplicaEntry {
    wire: RelativePath,
    logical: Value,
    info: Option<Value>,
}

/// Summary of the materialized entries in an offline restore.
#[derive(Default)]
pub struct Restored {
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub skipped_xattrs: usize,
}

/// Restore a new or empty directory from a native or SQLite ciphertext replica.
pub fn offline(
    key_file: &Path,
    database: &Path,
    replica: &Path,
    output: &Path,
) -> Result<Restored> {
    let key = ShareKey::parse(&fs::read_to_string(key_file)?)
        .context("expected a valid D or E share key")?;
    let encryption = key
        .encryption
        .context("offline decryption requires a D or E share key")?;
    let replica = replica.canonicalize()?;
    ensure!(replica.is_dir(), "replica is not a directory");
    let database = database.canonicalize()?;
    let database = if database.is_dir() {
        let state = database.join("state.json");
        if state.exists() {
            state
        } else {
            database.join("rustle-sync.sqlite3")
        }
    } else {
        database
    };

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = output
        .file_name()
        .context("output requires a directory name")?;
    let parent = parent.canonicalize()?;
    let output = parent.join(name);
    ensure!(
        !output.starts_with(&replica)
            && !replica.starts_with(&output)
            && !database.starts_with(&output),
        "choose an output directory separate from the replica and its database"
    );
    let existed = output_empty(&output)?;

    let lock_path = database
        .parent()
        .context("missing state directory")?
        .join("daemon.lock");
    let _guard = match OpenOptions::new()
        .read(true)
        .custom_flags(unix::OFlags::NOFOLLOW.bits() as i32)
        .open(lock_path)
    {
        Ok(file) => {
            fs2::FileExt::try_lock_shared(&file)
                .context("stop the replica daemon before restoring")?;
            Some(file)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let stage = tempfile::Builder::new()
        .prefix(".rustle-restore-")
        .tempdir_in(&parent)?;
    let mut output_set = Export::new(stage.path(), &replica, &key, &encryption);
    if database.file_name() == Some(OsStr::new("state.json")) {
        let (index, storage_key) = replica_index(&database, &key)?;
        for (entry, info) in read_replica_entries(&index, &storage_key)? {
            if let Some(entry) = signed_entry(entry, info, &key)? {
                output_set.add(entry)?;
            }
        }
    } else {
        database::read(&database, &replica, &key, |entry| output_set.add(entry))?;
    }
    let report = output_set.finish()?;
    ensure!(
        existed == output_empty(&output)?,
        "output directory changed during restoration"
    );
    let flags = if existed {
        RenameFlags::empty()
    } else {
        RenameFlags::NOREPLACE
    };
    unix::renameat_with(CWD, stage.path(), CWD, &output, flags)?;
    Ok(report)
}

fn output_empty(output: &Path) -> Result<bool> {
    match fs::symlink_metadata(output) {
        Ok(status) => {
            ensure!(
                status.is_dir() && output.read_dir()?.next().is_none(),
                "output must be new or empty"
            );
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn signed_entry(entry: Value, info: Option<Value>, key: &ShareKey) -> Result<Option<ReplicaEntry>> {
    let main = entry.field("main")?;
    if main.num("state")? == 2 {
        return Ok(None);
    }
    ensure!(main.num("state")? == 1, "invalid encrypted manifest state");
    Ok(Some(ReplicaEntry {
        wire: read_path(main.field("path")?)?,
        logical: key.logical(main)?,
        info,
    }))
}

struct Export<'a> {
    stage: &'a Path,
    replica: &'a Path,
    key: &'a ShareKey,
    encryption: &'a [u8; 16],
    seen: BTreeSet<RelativePath>,
    dirs: Vec<(PathBuf, Value)>,
    links: Vec<(PathBuf, OsString)>,
    report: Restored,
}

impl<'a> Export<'a> {
    fn new(
        stage: &'a Path,
        replica: &'a Path,
        key: &'a ShareKey,
        encryption: &'a [u8; 16],
    ) -> Self {
        Self {
            stage,
            replica,
            key,
            encryption,
            seen: BTreeSet::new(),
            dirs: Vec::new(),
            links: Vec::new(),
            report: Restored::default(),
        }
    }

    fn add(&mut self, entry: ReplicaEntry) -> Result<()> {
        let path = read_path(entry.logical.field("path")?)?;
        ensure!(
            path.iter().all(|part| visible_name(part)) && self.seen.insert(path.clone()),
            "unsafe or duplicate decrypted filename"
        );
        let mut target = self.stage.to_path_buf();
        for part in &path {
            target.push(OsStr::from_bytes(part));
        }
        let kind = entry.logical.num("type")?;
        if kind == 5 {
            self.report.skipped_xattrs += 1;
            return Ok(());
        }
        fs::create_dir_all(target.parent().context("missing restored parent")?)?;
        match kind {
            1 => {
                let mut source = open_share_file(self.replica, &entry.wire)?;
                let mut output = OpenOptions::new()
                    .mode(0o600)
                    .write(true)
                    .create_new(true)
                    .open(target)?;
                self.copy_file(&entry, &mut source, &mut output)?;
                set_time(&output, &entry.logical)?;
                output.sync_all()?;
                self.report.files += 1;
            }
            2 => {
                fs::create_dir_all(&target)?;
                self.dirs.push((target, entry.logical));
                self.report.directories += 1;
            }
            3 => {
                let data = entry.logical.data("link")?;
                ensure!(safe_link(data), "unsafe decrypted symbolic link");
                self.links
                    .push((target, OsStr::from_bytes(data).to_owned()));
                self.report.symlinks += 1;
            }
            _ => bail!("unsupported decrypted entry"),
        }
        Ok(())
    }

    fn copy_file(
        &self,
        entry: &ReplicaEntry,
        source: &mut fs::File,
        output: &mut impl Write,
    ) -> Result<()> {
        let size = entry.logical.number_or("size", 0)?;
        ensure!(
            u64::try_from(size)? == source.metadata()?.len(),
            "ciphertext length differs from the manifest"
        );
        if size != 0 {
            let info = entry
                .info
                .as_ref()
                .context("missing encrypted piece metadata")?;
            let (size, length) =
                validate_info(info, &dict([("main", entry.logical.clone())]), self.key)?;
            ensure!(length % 16 == 0, "invalid encrypted piece boundaries");
            let cipher = info.data("pieces")?;
            let plain = decrypt_piece_hashes(info, self.encryption)?;
            let mut buffer = vec![0; length.min(size)];
            for (index, offset) in (0..size).step_by(length).enumerate() {
                let data = &mut buffer[..length.min(size - offset)];
                let index = index * 20;
                source.read_exact(data)?;
                ensure!(
                    sha1(&[data]) == cipher[index..index + 20],
                    "ciphertext piece verification failed"
                );
                crypt_piece(
                    data,
                    self.encryption,
                    &plain[index..index + 20],
                    offset as u64,
                    0,
                );
                ensure!(
                    sha1(&[data]) == plain[index..index + 20],
                    "plaintext piece verification failed"
                );
                output.write_all(data)?;
            }
        }
        ensure!(
            source.read(&mut [0])? == 0,
            "ciphertext grew during restoration"
        );
        Ok(())
    }

    fn finish(mut self) -> Result<Restored> {
        for (target, link) in &self.links {
            symlink(link, target)?;
        }
        for (target, _) in &self.links {
            let relative = target.strip_prefix(self.stage)?;
            validate_link(self.stage, relative, 0)?;
        }
        self.dirs
            .sort_by_key(|(directory, _)| std::cmp::Reverse(directory.components().count()));
        for (directory, logical) in self.dirs {
            set_time(&fs::File::open(&directory)?, &logical)?;
        }
        Ok(self.report)
    }
}

fn set_time(file: &fs::File, logical: &Value) -> Result<()> {
    if let Some(value) = logical.get("mtime") {
        if let Ok(seconds) = u64::try_from(value.int()?) {
            let timestamp = UNIX_EPOCH
                .checked_add(Duration::from_secs(seconds))
                .context("invalid restored timestamp")?;
            file.set_times(FileTimes::new().set_modified(timestamp))?;
        }
    }
    Ok(())
}

fn validate_link(root: &Path, input: &Path, followed: usize) -> Result<()> {
    ensure!(followed <= 40, "cyclic restored symbolic link");
    let mut current = PathBuf::new();
    let mut components = input.components();
    while let Some(component) = components.next() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => ensure!(
                current.pop(),
                "symbolic link points outside the restored directory"
            ),
            Component::Normal(name) => {
                current.push(name);
                match fs::read_link(root.join(&current)) {
                    Ok(target) => {
                        ensure!(!target.is_absolute(), "unsafe restored symbolic link");
                        current.pop();
                        current.push(target);
                        current.push(components.as_path());
                        return validate_link(root, &current, followed + 1);
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound
                                | io::ErrorKind::InvalidInput
                                | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            _ => bail!("unsafe restored symbolic link"),
        }
    }
    Ok(())
}
