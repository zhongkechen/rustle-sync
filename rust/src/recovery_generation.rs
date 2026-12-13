// SPDX-License-Identifier: MPL-2.0

//! Read the selected offline v5 recovery index without trusting its content.

use anyhow::{ensure, Result};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{fstat, open, openat, FileType, Mode, OFlags};
use std::{fs::File, io::Read, path::Path};

fn generation(selector: &[u8]) -> Result<&str> {
    ensure!(
        selector.len() == 65
            && selector[64] == b'\n'
            && selector[..64]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "Invalid recovery selector"
    );
    Ok(std::str::from_utf8(&selector[..64])?)
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn directory(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
    Ok(openat(parent, name, directory_flags(), Mode::empty())?)
}

fn file(parent: &OwnedFd, name: &str, maximum: u64) -> Result<Vec<u8>> {
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    ensure!(
        FileType::from_raw_mode(fstat(fd.as_fd())?.st_mode) == FileType::RegularFile,
        "Recovery entry is not a regular file"
    );
    let mut output = Vec::new();
    File::from(fd).take(maximum + 1).read_to_end(&mut output)?;
    ensure!(
        output.len() as u64 <= maximum,
        "Recovery entry exceeds its size limit"
    );
    Ok(output)
}

/// Return opaque index bytes; this does not authenticate or restore a snapshot.
///
/// Read the selector once from a stopped replica. Never inspect other
/// generations when the selected one is missing or invalid.
pub fn selected_index(share_root: &Path, max_index_bytes: u64) -> Result<(String, Vec<u8>)> {
    ensure!(
        max_index_bytes < i64::MAX as u64,
        "Invalid recovery index limit"
    );
    let root = open(share_root, directory_flags(), Mode::empty())?;
    let recovery = directory(&directory(&root, ".sync")?, "Recovery")?;
    let selector = file(&recovery, "CURRENT", 65)?;
    let id = generation(&selector)?;
    let index = file(&directory(&recovery, id)?, "index", max_index_bytes)?;
    Ok((id.to_owned(), index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn read_only_selected_generation_no_fallback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        fs::create_dir_all(recovery.join(&old))?;
        fs::create_dir_all(recovery.join(&new))?;
        fs::write(recovery.join(&old).join("index"), b"old")?;
        fs::write(recovery.join(&new).join("index"), b"new")?;
        let current = recovery.join("CURRENT");
        fs::write(&current, format!("{old}\n"))?;
        assert_eq!(
            selected_index(root.path(), 3)?,
            (old.clone(), b"old".to_vec())
        );
        assert!(selected_index(root.path(), 2).is_err());
        fs::write(&current, format!("{new}\n"))?;
        assert_eq!(
            selected_index(root.path(), 3)?,
            (new.clone(), b"new".to_vec())
        );
        fs::remove_file(recovery.join(&new).join("index"))?;
        assert!(selected_index(root.path(), 3).is_err());
        symlink(
            recovery.join(&old).join("index"),
            recovery.join(&new).join("index"),
        )?;
        assert!(selected_index(root.path(), 3).is_err());
        for bad in [
            new.clone(),
            format!("{}\n", new.to_uppercase()),
            format!("{new}\n\n"),
        ] {
            fs::write(&current, bad)?;
            assert!(selected_index(root.path(), 3).is_err());
        }
        assert_eq!(fs::read(recovery.join(&old).join("index"))?, b"old");
        Ok(())
    }
}
