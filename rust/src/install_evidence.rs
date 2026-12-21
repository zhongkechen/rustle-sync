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

/// Observe below a verified, pinned root under the share lock. A missing
/// ancestor is unknown. A detached parent cannot prove a path result. This
/// read does not authorize a later filesystem mutation.
pub fn observe_regular_path(root: &File, path: &OsStr, byte_limit: u64) -> Option<Observation> {
    observe_with(root, path, |parent, name| {
        observe_regular_leaf(parent, name, byte_limit)
    })
}

fn observe_with(
    root: &File,
    path: &OsStr,
    observe: impl FnOnce(&File, &OsStr) -> Option<Observation>,
) -> Option<Observation> {
    let path = path.as_bytes();
    if path.is_empty() || path.len() >= 4096 || path.contains(&0) {
        return None;
    }
    let parts: Vec<_> = path.split(|&b| b == b'/').collect();
    if parts.len() > 256
        || parts
            .iter()
            .any(|&s| s.is_empty() || s == b"." || s == b"..")
    {
        return None;
    }
    let (leaf, ancestors) = parts.split_last()?;
    let mut dirs = Vec::<File>::with_capacity(ancestors.len());
    for part in ancestors {
        let parent = dirs.last().unwrap_or(root);
        let opened = openat(
            parent,
            OsStr::from_bytes(part),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        dirs.push(File::from(opened));
    }
    let leaf_parent = dirs.last().unwrap_or(root);
    let leaf = OsStr::from_bytes(leaf);
    let result = observe(leaf_parent, leaf)?;
    for (index, (child, part)) in dirs.iter().zip(ancestors).enumerate().rev() {
        let parent = if index == 0 { root } else { &dirs[index - 1] };
        let opened = fstat(child).ok()?;
        let named = statat(parent, OsStr::from_bytes(part), AtFlags::SYMLINK_NOFOLLOW).ok()?;
        if FileType::from_raw_mode(named.st_mode) != FileType::Directory
            || (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
        {
            return None;
        }
    }
    // The leaf may have changed while rechecking the parent chain.
    match (
        &result,
        statat(leaf_parent, leaf, AtFlags::SYMLINK_NOFOLLOW),
    ) {
        (Observation::Absent, Err(rustix::io::Errno::NOENT)) => Some(result),
        (
            Observation::Regular {
                fingerprint: observed,
                ..
            },
            Ok(info),
        ) if *observed == fingerprint(&info) => Some(result),
        _ => None,
    }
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

/// The desired effect of an operation, known before filesystem mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedResult {
    Replace([u8; 32]),
    Delete,
}

impl ExpectedResult {
    fn matches(&self, observed: &Observation) -> bool {
        match (self, observed) {
            (Self::Delete, Observation::Absent) => true,
            (Self::Replace(expected), Observation::Regular { digest, .. }) => expected == digest,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    Unfinished,
    VerifyResult,
    Complete,
    Block,
}

/// Per-path evidence, scoped by the caller to a locked plan. Expected and
/// observed effects are separate: only the latter is recorded after syncing
/// the resulting file and parent directory. This does not persist a record.
pub struct PathCheckpoint {
    expected: ExpectedResult,
    before: Observation,
    phase: InstallPhase,
    result: Option<Observation>,
}

impl PathCheckpoint {
    pub fn new(
        expected: ExpectedResult,
        before: Observation,
        phase: InstallPhase,
        result: Option<Observation>,
    ) -> Result<Self, &'static str> {
        if result.as_ref().is_some_and(|r| !expected.matches(r)) {
            return Err("invalid recorded result");
        }
        if (phase == InstallPhase::Planned && result.is_some())
            || (phase == InstallPhase::Complete && result.is_none())
        {
            return Err("invalid phase/result combination");
        }
        Ok(Self {
            expected,
            before,
            phase,
            result,
        })
    }

    /// Classify under the share lock. A result matching the expected digest
    /// after interruption still requires metadata verification, fsync and
    /// a durable record; it is not by itself a completed checkpoint.
    pub fn recover(&self, observed: Option<&Observation>) -> RecoveryAction {
        let Some(observed) = observed else {
            return RecoveryAction::Block;
        };
        match self.phase {
            InstallPhase::Blocked => RecoveryAction::Block,
            InstallPhase::Complete if self.result.as_ref() == Some(observed) => {
                RecoveryAction::Complete
            }
            InstallPhase::Complete => RecoveryAction::Block,
            // Same bytes can still require metadata changes.
            InstallPhase::Planned if &self.before == observed => RecoveryAction::Unfinished,
            InstallPhase::Planned if self.expected.matches(observed) => {
                RecoveryAction::VerifyResult
            }
            InstallPhase::Planned => RecoveryAction::Block,
        }
    }

    /// Select the recorded base for retiring a plan under the share lock,
    /// only once history proves a new sole successor covering all heads.
    /// VerifyResult/Block retain the old evidence; neither is a new base.
    /// The caller must still atomically persist the replacement plan.
    pub fn successor_base(
        &self,
        observed: Option<&Observation>,
    ) -> (RecoveryAction, Option<&Observation>) {
        let action = self.recover(observed);
        let base = match action {
            RecoveryAction::Unfinished => Some(&self.before),
            RecoveryAction::Complete => self.result.as_ref(),
            RecoveryAction::VerifyResult | RecoveryAction::Block => None,
        };
        (action, base)
    }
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

    #[test]
    fn nested_evidence_distinguishes_missing_leaf_from_unknown_parent() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        fs::create_dir(path.join("parent")).unwrap();
        symlink(path.join("parent"), path.join("alias")).unwrap();
        let root = File::open(path).unwrap();
        let observe = |name: &str| observe_regular_path(&root, OsStr::new(name), 16);
        assert_eq!(observe("parent/leaf"), Some(Observation::Absent));
        for name in [
            "missing/leaf",
            "alias/leaf",
            "/parent/leaf",
            "parent//leaf",
            "parent/./leaf",
            "parent/../leaf",
            "leaf/",
            "nul\0/leaf",
        ] {
            assert!(observe(name).is_none(), "{name:?}");
        }
        assert!(observe(&("a/".repeat(256) + "leaf")).is_none());
        assert!(observe(&"x".repeat(4096)).is_none());
        let evidence = observe_with(&root, OsStr::new("parent/leaf"), |parent, leaf| {
            let evidence = observe_regular_leaf(parent, leaf, 16);
            fs::write(path.join("parent/leaf"), b"new").unwrap();
            evidence
        });
        assert!(evidence.is_none());
        assert_eq!(fs::read(path.join("parent/leaf")).unwrap(), b"new");
        fs::write(path.join("parent/leaf"), b"old").unwrap();
        assert!(matches!(
            observe("parent/leaf"),
            Some(Observation::Regular { .. })
        ));
        let evidence = observe_with(&root, OsStr::new("parent/leaf"), |parent, leaf| {
            let evidence = observe_regular_leaf(parent, leaf, 16);
            fs::rename(path.join("parent"), path.join("detached")).unwrap();
            fs::create_dir(path.join("parent")).unwrap();
            fs::write(path.join("parent/leaf"), b"new").unwrap();
            evidence
        });
        assert!(evidence.is_none());
        assert_eq!(fs::read(path.join("parent/leaf")).unwrap(), b"new");
    }

    #[test]
    fn expected_and_observed_checkpoint_recovery() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("leaf");
        let parent = File::open(temp.path()).unwrap();
        let observe = || observe_regular_leaf(&parent, OsStr::new("leaf"), 16);
        fs::write(&path, b"old").unwrap();
        let before = observe().unwrap();
        let expected = ExpectedResult::Replace(Sha256::digest(b"next").into());
        let planned = PathCheckpoint::new(
            expected.clone(),
            before.clone(),
            InstallPhase::Planned,
            None,
        )
        .unwrap();
        assert_eq!(planned.recover(Some(&before)), RecoveryAction::Unfinished);
        assert_eq!(
            planned.successor_base(Some(&before)),
            (RecoveryAction::Unfinished, Some(&before))
        );
        assert_eq!(planned.successor_base(None), (RecoveryAction::Block, None));
        assert_eq!(planned.recover(None), RecoveryAction::Block);
        assert_eq!(
            planned.recover(Some(&Observation::Absent)),
            RecoveryAction::Block
        );
        let same = PathCheckpoint::new(
            ExpectedResult::Replace(Sha256::digest(b"old").into()),
            before.clone(),
            InstallPhase::Planned,
            None,
        )
        .unwrap();
        assert_eq!(same.recover(Some(&before)), RecoveryAction::Unfinished);

        fs::write(&path, b"next").unwrap();
        let result = observe().unwrap();
        assert_eq!(planned.recover(Some(&result)), RecoveryAction::VerifyResult);
        assert_eq!(
            planned.successor_base(Some(&result)),
            (RecoveryAction::VerifyResult, None)
        );
        let complete = PathCheckpoint::new(
            expected.clone(),
            before.clone(),
            InstallPhase::Complete,
            Some(result.clone()),
        )
        .unwrap();
        assert_eq!(complete.recover(Some(&result)), RecoveryAction::Complete);
        assert_eq!(
            complete.successor_base(Some(&result)),
            (RecoveryAction::Complete, Some(&result))
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let modified = observe().unwrap();
        assert!(expected.matches(&modified));
        assert_eq!(complete.recover(Some(&modified)), RecoveryAction::Block);
        assert_eq!(
            complete.successor_base(Some(&modified)),
            (RecoveryAction::Block, None)
        );
        let blocked = PathCheckpoint::new(
            expected.clone(),
            before.clone(),
            InstallPhase::Blocked,
            Some(result.clone()),
        )
        .unwrap();
        assert_eq!(blocked.recover(Some(&result)), RecoveryAction::Block);
        assert_eq!(
            blocked.successor_base(Some(&result)),
            (RecoveryAction::Block, None)
        );
        let new = PathCheckpoint::new(
            expected.clone(),
            Observation::Absent,
            InstallPhase::Planned,
            None,
        )
        .unwrap();
        assert_eq!(
            new.successor_base(Some(&Observation::Absent)),
            (RecoveryAction::Unfinished, Some(&Observation::Absent))
        );

        let delete = PathCheckpoint::new(
            ExpectedResult::Delete,
            modified.clone(),
            InstallPhase::Planned,
            None,
        )
        .unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(
            delete.recover(observe().as_ref()),
            RecoveryAction::VerifyResult
        );
        let deleted = PathCheckpoint::new(
            ExpectedResult::Delete,
            modified,
            InstallPhase::Complete,
            Some(Observation::Absent),
        )
        .unwrap();
        assert_eq!(
            deleted.recover(observe().as_ref()),
            RecoveryAction::Complete
        );
        assert_eq!(
            deleted.successor_base(observe().as_ref()),
            (RecoveryAction::Complete, Some(&Observation::Absent))
        );
        fs::write(&path, b"next").unwrap();
        assert_eq!(deleted.recover(observe().as_ref()), RecoveryAction::Block);
        assert_eq!(
            deleted.successor_base(observe().as_ref()),
            (RecoveryAction::Block, None)
        );
        assert_eq!(fs::read(&path).unwrap(), b"next");

        for (expected, phase, result) in [
            (expected.clone(), InstallPhase::Complete, None),
            (
                expected.clone(),
                InstallPhase::Planned,
                Some(result.clone()),
            ),
            (
                expected.clone(),
                InstallPhase::Complete,
                Some(before.clone()),
            ),
            (expected, InstallPhase::Complete, Some(Observation::Absent)),
            (ExpectedResult::Delete, InstallPhase::Complete, Some(result)),
        ] {
            assert!(PathCheckpoint::new(expected, before.clone(), phase, result).is_err());
        }
    }
}
