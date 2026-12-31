// SPDX-License-Identifier: MPL-2.0

//! Offline restoration from a stopped ciphertext replica.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{self as unix, RenameFlags, CWD};

use crate::bencode::{dict, Value};
use crate::crypto::{
    crypt_piece, decrypt_piece_hashes, link_destination, read_path, sha1, RelativePath, ShareKey,
};
use crate::folder::{open_share_file, safe_share_symlink, visible_name};
use crate::transfer::validate_info;

pub(crate) mod database;
pub(crate) mod portable;
mod snapshot;

pub(super) struct ReplicaEntry {
    wire: RelativePath,
    logical: Value,
    info: Option<Value>,
    external: bool,
}

/// Summary of the materialized entries in an offline restore.
#[derive(Default)]
pub struct Restored {
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub skipped_xattrs: usize,
    pub portable: bool,
}

/// Restore a new or empty directory from a v1 or supported external SQLite ciphertext replica.
pub fn offline(
    key_file: &Path,
    database: &Path,
    replica: &Path,
    output: &Path,
) -> Result<Restored> {
    offline_with_public_key(key_file, None, database, replica, output)
}

/// Restore a replica, optionally supplying its hex-encoded signing public key.
pub fn offline_with_public_key(
    key_file: &Path,
    public_key_file: Option<&Path>,
    database: &Path,
    replica: &Path,
    output: &Path,
) -> Result<Restored> {
    let key = ShareKey::parse(&crate::startup_config::read_key_file(key_file)?)
        .context("expected a valid D or E share key")?;
    let encryption = key
        .encryption
        .context("offline decryption requires a D or E share key")?;
    let explicit_public = public_key_file
        .map(|file| {
            let data = hex::decode(crate::startup_config::read_key_file(file)?.trim())?;
            key.verify_public(&data)
                .context("public signing key does not match the replica share key")
        })
        .transpose()?;
    let public = key
        .signer
        .as_ref()
        .map(|signer| signer.verifying_key())
        .or(explicit_public);
    let replica = replica.canonicalize()?;
    ensure!(replica.is_dir(), "replica is not a directory");
    let database = database.canonicalize()?;
    let portable = database == replica.join(".sync").join("Recovery");
    let database = if database.is_dir() && !portable {
        database.join("rustle-sync.sqlite3")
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
    let _guard = if portable {
        None
    } else {
        match OpenOptions::new()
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
        }
    };
    let stage = tempfile::Builder::new()
        .prefix(".rustle-restore-")
        .tempdir_in(&parent)?;
    let mut output_set = Export::new(stage.path(), &replica, &key, &encryption);
    if portable {
        portable::restore(&replica, &key, public, |entry, source| {
            output_set.add_with_source(entry, Some(source))
        })?;
    } else {
        database::read(&database, &replica, &key, public, |entry| {
            output_set.add(entry)
        })?;
    }
    let mut report = output_set.finish()?;
    report.portable = portable;
    ensure!(
        existed == output_empty(&output)?,
        "output directory changed during restoration"
    );
    if existed {
        unix::renameat(CWD, stage.path(), CWD, &output)?;
    } else {
        unix::renameat_with(CWD, stage.path(), CWD, &output, RenameFlags::NOREPLACE)?;
    }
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
        external: false,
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
    attributes: Vec<ReplicaEntry>,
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
            attributes: Vec::new(),
            report: Restored::default(),
        }
    }

    fn add(&mut self, entry: ReplicaEntry) -> Result<()> {
        self.add_with_source(entry, None)
    }

    fn add_with_source(
        &mut self,
        entry: ReplicaEntry,
        source: Option<&mut dyn Read>,
    ) -> Result<()> {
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
            if entry.external {
                // Split external indexes do not define Rustle's stream sidecar.
                self.report.skipped_xattrs += 1;
            } else {
                ensure!(
                    path.len() >= 2 && (1..=65536).contains(&entry.logical.num("size")?),
                    "invalid encrypted stream entry"
                );
                self.attributes.push(entry);
            }
            return Ok(());
        }
        fs::create_dir_all(target.parent().context("missing restored parent")?)?;
        match kind {
            1 => {
                let mut file;
                let source: &mut dyn Read = if let Some(source) = source {
                    source
                } else {
                    file = open_share_file(self.replica, &entry.wire)?;
                    ensure!(
                        u64::try_from(entry.logical.number_or("size", 0)?)?
                            == file.metadata()?.len(),
                        "ciphertext length differs from the manifest"
                    );
                    &mut file
                };
                let mut output = OpenOptions::new()
                    .mode(0o600)
                    .write(true)
                    .create_new(true)
                    .open(target)?;
                self.copy_file(&entry, source, &mut output)?;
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
                ensure!(
                    link_destination(&path, data).is_some(),
                    "unsafe decrypted symbolic link"
                );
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
        source: &mut dyn Read,
        output: &mut impl Write,
    ) -> Result<()> {
        let size = entry.logical.number_or("size", 0)?;
        ensure!(size >= 0, "invalid ciphertext length");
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
        for entry in &self.attributes {
            let path = read_path(entry.logical.field("path")?)?;
            let (name, parent) = path.split_last().context("missing stream parent")?;
            let file = open_share_file(self.stage, parent)?;
            let storage = crate::crypto::ciphertext_stream_path(&entry.wire);
            let mut source = open_share_file(self.replica, &storage)?;
            let mut value = Vec::new();
            self.copy_file(entry, &mut source, &mut value)?;
            match unix::fsetxattr(
                &file,
                OsStr::from_bytes(name),
                &value,
                unix::XattrFlags::empty(),
            ) {
                Ok(()) => file.sync_all()?,
                Err(error)
                    if matches!(
                        error,
                        rustix::io::Errno::OPNOTSUPP
                            | rustix::io::Errno::NOSYS
                            | rustix::io::Errno::PERM
                    ) =>
                {
                    self.report.skipped_xattrs += 1;
                }
                Err(error) => return Err(error.into()),
            }
        }
        for (target, link) in &self.links {
            symlink(link, target)?;
        }
        for (target, link) in &self.links {
            let relative: RelativePath = target
                .strip_prefix(self.stage)?
                .iter()
                .map(|part| part.as_bytes().to_vec())
                .collect();
            ensure!(
                safe_share_symlink(self.stage, &relative, link.as_os_str().as_bytes())?,
                "unsafe decrypted symbolic link"
            );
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
