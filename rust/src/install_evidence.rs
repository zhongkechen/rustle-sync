// SPDX-License-Identifier: MPL-2.0

//! Read-only leaf evidence for interrupted snapshot installation on Linux.

use crate::snapshot_history::{reconcile_install_path, InstallPhase, PathAction};
use rustix::fs::{fstat, openat, statat, AtFlags, FileType, Mode, OFlags, Stat};
use sha2::{Digest, Sha256};
use std::{ffi::OsStr, fs::File, io::Read, os::unix::ffi::OsStrExt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Absent,
    Regular {
        fingerprint: [i128; 6],
        digest: [u8; 32],
    },
}

fn fingerprint(info: &Stat) -> [i128; 6] {
    [
        info.st_dev as i128,
        info.st_ino as i128,
        info.st_mode as i128,
        info.st_size as i128,
        info.st_mtime as i128 * 1_000_000_000 + info.st_mtime_nsec as i128,
        info.st_ctime as i128 * 1_000_000_000 + info.st_ctime_nsec as i128,
    ]
}

/// Observe under the share lock and a verified parent; never write.
pub fn observe_regular_leaf(parent: &File, name: &OsStr, byte_limit: u64) -> Option<Observation> {
    let leaf = name.as_bytes();
    if leaf.is_empty() || leaf == b"." || leaf == b".." || leaf.contains(&b'/') || leaf.contains(&0)
    {
        return None;
    }
    let leading = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(info) => info,
        Err(rustix::io::Errno::NOENT) => return Some(Observation::Absent),
        Err(_) => return None,
    };
    if FileType::from_raw_mode(leading.st_mode) != FileType::RegularFile {
        return None;
    }
    let mut remaining = u64::try_from(leading.st_size).ok()?;
    if remaining > byte_limit {
        return None;
    }
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let initial = fstat(&fd).ok()?;
    if fingerprint(&initial) != fingerprint(&leading) {
        return None;
    }
    let mut file = File::from(fd);
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    while remaining > 0 {
        let cap = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..cap]).ok()?;
        if read == 0 {
            return None;
        }
        digest.update(&buffer[..read]);
        remaining -= read as u64;
    }
    let initial = fingerprint(&initial);
    let after = fstat(&file).ok()?;
    let path = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    if fingerprint(&after) != initial || fingerprint(&path) != initial {
        return None;
    }
    Some(Observation::Regular {
        fingerprint: initial,
        digest: digest.finalize().into(),
    })
}

/// Unknown observations never match, even against unknown records.
pub fn reconcile_observed_path(
    phase: InstallPhase,
    before: Option<&Observation>,
    after: Option<&Observation>,
    observed: Option<&Observation>,
) -> PathAction {
    reconcile_install_path(
        phase,
        observed.is_some() && observed == before,
        observed.is_some() && observed == after,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn actual_leaf_evidence_preserves_recreated_deleted_path() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("leaf");
        let parent = File::open(temp.path()).unwrap();
        let observe = |cap| observe_regular_leaf(&parent, OsStr::new("leaf"), cap);
        fs::write(&path, b"old").unwrap();
        let before = observe(3).unwrap();
        assert!(observe(2).is_none());
        fs::remove_file(&path).unwrap();
        let after = observe(3).unwrap();
        assert_eq!(after, Observation::Absent);
        assert_eq!(
            reconcile_observed_path(
                InstallPhase::Planned,
                Some(&before),
                Some(&after),
                observe(3).as_ref()
            ),
            PathAction::Complete
        );
        fs::write(&path, b"new").unwrap();
        assert_eq!(
            reconcile_observed_path(
                InstallPhase::Complete,
                Some(&before),
                Some(&after),
                observe(3).as_ref()
            ),
            PathAction::Block
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        fs::remove_file(&path).unwrap();
        symlink("not-present", &path).unwrap();
        assert!(observe(3).is_none());
        assert_eq!(
            reconcile_observed_path(InstallPhase::Planned, None, None, observe(3).as_ref()),
            PathAction::Block
        );
        assert!(observe_regular_leaf(&parent, OsStr::new("../leaf"), 3).is_none());
    }
}
