// SPDX-License-Identifier: MPL-2.0
//! Private-file credential source and offline envelope maintenance.

use crate::volume_key::VolumeKey;
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use subtle::ConstantTimeEq;

const HEADER_LIMIT: usize = 148;

fn read_private(path: &Path, size: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.mode() & 0o077 == 0 && metadata.nlink() == 1,
        "Expected a private regular file with no other hard links"
    );
    let mut data = Vec::with_capacity(size + 1);
    file.take((size + 1) as u64).read_to_end(&mut data)?;
    Ok(data)
}

/// Read raw 32 bytes from a private regular file outside the volume.
pub fn credential(volume: &Path, path: &Path) -> Result<[u8; 32]> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let absolute = parent
        .canonicalize()?
        .join(path.file_name().context("Missing credential file name")?);
    ensure!(
        !absolute.starts_with(volume.canonicalize()?),
        "Unlock credentials must be outside the volume"
    );
    read_private(&absolute, 32)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid unlock credential length"))
}

/// Verify, fsync, and atomically replace a stopped volume's key envelope.
/// If an error occurs after renaming, retain both old and new credentials.
/// Existing recovery slots cannot be silently removed.
pub fn rotate(
    volume: &Path,
    old: &[u8; 32],
    old_is_recovery: bool,
    primary: &[u8; 32],
    recovery: Option<&[u8; 32]>,
) -> Result<()> {
    let volume = volume.canonicalize()?;
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(volume.join("daemon.lock"))?;
    ensure!(guard.metadata()?.is_file(), "Invalid daemon lock file");
    fs2::FileExt::try_lock_exclusive(&guard).context("Volume is already in use")?;
    let header = volume.join("volume.key");
    let current = read_private(&header, HEADER_LIMIT)?;
    let key = VolumeKey::unlock(&current, old, old_is_recovery)?;
    ensure!(
        current[9] != 2 || recovery.is_some(),
        "A replacement recovery credential is required"
    );
    let updated = key.wrap(primary, recovery)?;
    for (slot, secret) in std::iter::once((false, primary)).chain(recovery.map(|k| (true, k))) {
        let test = VolumeKey::unlock(&updated, secret, slot)?;
        ensure!(
            bool::from(test.database_key()?.ct_eq(&key.database_key()?)),
            "Replacement envelope verification failed"
        );
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".volume-key-")
        .tempfile_in(&volume)?;
    tmp.write_all(&updated)?;
    tmp.as_file().sync_all()?;
    fs::rename(tmp.path(), &header)?;
    File::open(&volume)?.sync_all()?;
    Ok(())
}
