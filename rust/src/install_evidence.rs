// SPDX-License-Identifier: MPL-2.0

//! Read-only leaf evidence for interrupted snapshot installation on Linux.

use crate::snapshot_history::{
    reconcile_install_path, History, Id, InstallPhase, PathAction, PlanAction,
};
use rustix::fs::{fstat, openat, statat, AtFlags, FileType, Mode, OFlags, Stat};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
#[derive(Clone, Debug, PartialEq, Eq)]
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

const MAX_PLAN_PATHS: usize = 100_000;
const MAX_PLAN_PATH_BYTES: usize = 16 * 1024 * 1024;

/// A previous plan record and its independently classified successor base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorPath {
    pub path: Vec<u8>,
    pub previous: PathCheckpoint,
    pub action: RecoveryAction,
    pub base: Option<Observation>,
}

/// Prepare every old regular-file path for replacement, not a durable plan.
/// Require a verified sole successor, preserve blocked or unobserved paths
/// and old deletion evidence even when the new inventory omits those paths.
/// The caller holds the share lock, supplies the complete durable old plan
/// and fresh observations, and must still commit to protected storage atomically.
pub fn successor_plan_bases(
    history: &History,
    pending: Id,
    previous_heads: &[Id],
    current_heads: &[Id],
    records: &[(Vec<u8>, PathCheckpoint)],
    observations: &BTreeMap<Vec<u8>, Option<Observation>>,
    budget: usize,
) -> Result<Option<Vec<SuccessorPath>>, &'static str> {
    if history.plan_interrupted_install(pending, previous_heads, current_heads, budget)?
        != PlanAction::Replace
    {
        return Ok(None);
    }
    classify_plan_bases(records, observations).map(Some)
}

fn classify_plan_bases(
    records: &[(Vec<u8>, PathCheckpoint)],
    observations: &BTreeMap<Vec<u8>, Option<Observation>>,
) -> Result<Vec<SuccessorPath>, &'static str> {
    if records.len() > MAX_PLAN_PATHS || observations.len() > records.len() {
        return Err("invalid or oversized successor plan");
    }
    let mut old = BTreeMap::new();
    let mut total = 0;
    for (path, record) in records {
        if path.is_empty() || path.len() >= 4096 || path.contains(&0) {
            return Err("invalid successor path record");
        }
        let parts: Vec<_> = path.split(|&b| b == b'/').collect();
        if parts.len() > 256
            || parts
                .iter()
                .any(|&part| part.is_empty() || part == b"." || part == b"..")
        {
            return Err("invalid successor path");
        }
        total += path.len();
        if total > MAX_PLAN_PATH_BYTES || old.insert(path.as_slice(), record).is_some() {
            return Err("duplicate or oversized successor plan");
        }
    }
    if observations
        .keys()
        .any(|path| !old.contains_key(path.as_slice()))
    {
        return Err("observation is outside the old plan");
    }
    let mut result = Vec::with_capacity(old.len());
    for (path, previous) in &old {
        // A regular-file leaf cannot also be an ancestor of another regular
        // leaf in this component. Defer directory transformations.
        if path
            .iter()
            .enumerate()
            .any(|(index, &byte)| byte == b'/' && old.contains_key(&path[..index]))
        {
            return Err("overlapping regular-file paths");
        }
        let (action, base) =
            previous.successor_base(observations.get(*path).and_then(Option::as_ref));
        result.push(SuccessorPath {
            path: path.to_vec(),
            previous: (**previous).clone(),
            action,
            base: base.cloned(),
        });
    }
    Ok(result)
}

/// The complete candidate retains the old record even if no new operation
/// was proposed or if its base is no longer verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementPath {
    pub path: Vec<u8>,
    pub previous: Option<SuccessorPath>,
    pub proposed: Option<PathCheckpoint>,
    pub ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementPlan {
    pub pending: Id,
    pub previous_heads: Vec<Id>,
    pub target: Id,
    pub paths: Vec<ReplacementPath>,
}

/// The proposed operations must come from the verified inventory and a
/// trusted baseline. A matching fresh observation is not a source of that
/// baseline. This prepares records only; it grants no filesystem authority
/// and does not persist a replacement or advance the applied snapshot.
pub fn prepare_successor_plan(
    history: &History,
    pending: Id,
    previous_heads: &[Id],
    current_heads: &[Id],
    records: &[(Vec<u8>, PathCheckpoint)],
    proposed: &[(Vec<u8>, PathCheckpoint)],
    observations: &BTreeMap<Vec<u8>, Option<Observation>>,
    budget: usize,
) -> Result<Option<ReplacementPlan>, &'static str> {
    if history.plan_interrupted_install(pending, previous_heads, current_heads, budget)?
        != PlanAction::Replace
    {
        return Ok(None);
    }
    if records.len() > MAX_PLAN_PATHS
        || proposed.len() > MAX_PLAN_PATHS
        || observations.len() > MAX_PLAN_PATHS
    {
        return Err("oversized replacement plan");
    }
    let old: BTreeMap<_, _> = records
        .iter()
        .map(|(path, row)| (path.as_slice(), row))
        .collect();
    let new: BTreeMap<_, _> = proposed
        .iter()
        .map(|(path, row)| (path.as_slice(), row))
        .collect();
    if old.len() != records.len() || new.len() != proposed.len() {
        return Err("duplicate replacement path");
    }
    let paths: std::collections::BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
    if paths.len() > MAX_PLAN_PATHS
        || observations
            .keys()
            .any(|path| !paths.contains(path.as_slice()))
    {
        return Err("invalid replacement paths or observations");
    }
    let mut total = 0;
    for path in &paths {
        let parts: Vec<_> = path.split(|&byte| byte == b'/').collect();
        if path.is_empty()
            || path.len() >= 4096
            || path.contains(&0)
            || parts.len() > 256
            || parts
                .iter()
                .any(|&part| part.is_empty() || part == b"." || part == b"..")
        {
            return Err("invalid replacement path");
        }
        total += path.len();
        if total > MAX_PLAN_PATH_BYTES {
            return Err("oversized replacement path bytes");
        }
        if path
            .iter()
            .enumerate()
            .any(|(i, &byte)| byte == b'/' && paths.contains(&path[..i]))
        {
            return Err("overlapping replacement paths");
        }
    }
    if new.values().any(|row| row.phase != InstallPhase::Planned) {
        return Err("replacement operation must be planned");
    }
    let old_observations = observations
        .iter()
        .filter(|(path, _)| old.contains_key(path.as_slice()))
        .map(|(path, obs)| (path.clone(), obs.clone()))
        .collect();
    let classified = classify_plan_bases(records, &old_observations)?;
    let mut previous: BTreeMap<_, _> = classified
        .into_iter()
        .map(|row| (row.path.clone(), row))
        .collect();
    let mut result = Vec::with_capacity(paths.len());
    for path in paths {
        let prior = previous.remove(path);
        let requested = new.get(path).copied();
        let base = match &prior {
            Some(row) => row.base.as_ref(),
            None => observations.get(path).and_then(Option::as_ref),
        };
        let ready = requested.is_some_and(|row| base == Some(&row.before));
        result.push(ReplacementPath {
            path: path.to_vec(),
            previous: prior,
            proposed: requested.cloned(),
            ready,
        });
    }
    Ok(Some(ReplacementPlan {
        pending,
        previous_heads: previous_heads.to_vec(),
        target: current_heads[0],
        paths: result,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn whole_successor_plan_preserves_every_old_path() -> Result<(), &'static str> {
        use crate::snapshot_history::{origin, Header};
        let share = std::array::from_fn(|i| i as u8);
        let mut history = History::new(share, 20);
        let mut header = |root, mut parents: Vec<Id>| {
            parents.sort();
            history
                .add_verified_header(Header::new(share, [root; 32], parents)?)
                .map(|id| id.unwrap())
        };
        let a = header(1, vec![origin(&share)])?;
        let b = header(2, vec![a])?;
        let c = header(3, vec![b])?;
        let d = header(4, vec![a])?;
        let m = header(5, vec![c, d])?;
        let tmp = tempfile::tempdir().unwrap();
        let root = File::open(tmp.path()).unwrap();
        let observe = |path: &str| observe_regular_path(&root, OsStr::new(path), 32);
        for name in ["x", "y", "z", "blocked"] {
            fs::write(tmp.path().join(name), b"old").unwrap();
        }
        let old_x = observe("x").unwrap();
        let old_y = observe("y").unwrap();
        let old_z = observe("z").unwrap();
        let old_blocked = observe("blocked").unwrap();
        fs::remove_file(tmp.path().join("x")).unwrap();
        let expected = ExpectedResult::Replace(Sha256::digest(b"next").into());
        fs::write(tmp.path().join("z"), b"next").unwrap();
        let deleted = PathCheckpoint::new(
            ExpectedResult::Delete,
            old_x,
            InstallPhase::Complete,
            Some(Observation::Absent),
        )?;
        let untouched =
            PathCheckpoint::new(expected.clone(), old_y.clone(), InstallPhase::Planned, None)?;
        let unrecorded = PathCheckpoint::new(expected.clone(), old_z, InstallPhase::Planned, None)?;
        let blocked = PathCheckpoint::new(expected, old_blocked, InstallPhase::Blocked, None)?;
        let records = vec![
            (b"y".to_vec(), untouched.clone()),
            (b"x".to_vec(), deleted.clone()),
            (b"z".to_vec(), unrecorded),
            (b"blocked".to_vec(), blocked.clone()),
        ];
        let mut observations = BTreeMap::from([
            (b"x".to_vec(), observe("x")),
            (b"y".to_vec(), observe("y")),
            (b"z".to_vec(), observe("z")),
        ]);
        let mut fork = [b, d];
        fork.sort();
        assert!(
            successor_plan_bases(&history, b, &[b], &fork, &records, &observations, 100)?.is_none()
        );
        for current in [b, d] {
            assert!(successor_plan_bases(
                &history,
                b,
                &[b],
                &[current],
                &records,
                &observations,
                100
            )?
            .is_none());
        }
        assert!(
            successor_plan_bases(&history, b, &[b], &[c], &records, &observations, 0)?.is_none()
        );
        let first =
            successor_plan_bases(&history, b, &[b], &[c], &records, &observations, 100)?.unwrap();
        assert_eq!(
            first
                .iter()
                .map(|row| row.path.as_slice())
                .collect::<Vec<_>>(),
            vec![b"blocked".as_slice(), b"x", b"y", b"z"]
        );
        assert_eq!(
            first
                .iter()
                .map(|row| (row.action, row.base.clone()))
                .collect::<Vec<_>>(),
            vec![
                (RecoveryAction::Block, None),
                (RecoveryAction::Complete, Some(Observation::Absent)),
                (RecoveryAction::Unfinished, Some(old_y)),
                (RecoveryAction::VerifyResult, None),
            ]
        );
        let missing = observations.remove(b"y".as_slice()).unwrap();
        let unknown =
            successor_plan_bases(&history, b, &[b], &[c], &records, &observations, 100)?.unwrap();
        assert_eq!(unknown[2].action, RecoveryAction::Block);
        assert_eq!(unknown[2].previous, untouched);
        assert!(unknown[2].base.is_none());
        observations.insert(b"y".to_vec(), missing);
        let restore = [(
            b"x".to_vec(),
            PathCheckpoint::new(
                ExpectedResult::Replace(Sha256::digest(b"next").into()),
                Observation::Absent,
                InstallPhase::Planned,
                None,
            )?,
        )];
        let restored = prepare_successor_plan(
            &history,
            b,
            &[b],
            &[c],
            &records,
            &restore,
            &observations,
            100,
        )?
        .unwrap();
        assert!(restored.paths[1].ready);
        assert_eq!(
            restored.paths[1].previous.as_ref().unwrap().previous,
            deleted
        );
        assert!(!restored.paths[2].ready);
        fs::write(tmp.path().join("x"), b"recreated").unwrap();
        observations.insert(b"x".to_vec(), observe("x"));
        let mut previous = [c, d];
        previous.sort();
        let result =
            successor_plan_bases(&history, b, &previous, &[m], &records, &observations, 100)?
                .unwrap();
        assert_eq!(result[1].action, RecoveryAction::Block);
        assert!(result[1].base.is_none());
        assert_eq!(result[1].previous, deleted);
        assert_eq!(result[0].previous, blocked);
        let new_file = PathCheckpoint::new(
            ExpectedResult::Replace(Sha256::digest(b"next").into()),
            Observation::Absent,
            InstallPhase::Planned,
            None,
        )?;
        let proposed = vec![
            (
                b"x".to_vec(),
                PathCheckpoint::new(
                    ExpectedResult::Delete,
                    observe("x").unwrap(),
                    InstallPhase::Planned,
                    None,
                )?,
            ),
            (b"y".to_vec(), untouched.clone()),
            (
                b"z".to_vec(),
                PathCheckpoint::new(
                    ExpectedResult::Delete,
                    observe("z").unwrap(),
                    InstallPhase::Planned,
                    None,
                )?,
            ),
            (b"new".to_vec(), new_file.clone()),
        ];
        let mut all_observations = observations.clone();
        all_observations.insert(b"new".to_vec(), observe("new"));
        let replacement = prepare_successor_plan(
            &history,
            b,
            &[b],
            &[c],
            &records,
            &proposed,
            &all_observations,
            100,
        )?
        .unwrap();
        assert_eq!(
            (
                replacement.pending,
                replacement.previous_heads.as_slice(),
                replacement.target
            ),
            (b, &[b][..], c)
        );
        let replacement = replacement.paths;
        assert_eq!(
            replacement
                .iter()
                .map(|row| (row.path.as_slice(), row.ready))
                .collect::<Vec<_>>(),
            vec![
                (b"blocked".as_slice(), false),
                (b"new", true),
                (b"x", false),
                (b"y", true),
                (b"z", false)
            ]
        );
        assert_eq!(replacement[0].previous.as_ref().unwrap().previous, blocked);
        assert!(replacement[0].proposed.is_none());
        assert_eq!(replacement[2].previous.as_ref().unwrap().previous, deleted);
        assert_eq!(replacement[3].proposed.as_ref(), Some(&untouched));
        assert!(prepare_successor_plan(
            &history,
            b,
            &[b],
            &[d],
            &records,
            &proposed,
            &all_observations,
            100
        )?
        .is_none());
        for invalid in [
            (b"blocked/child".to_vec(), new_file),
            (b"y".to_vec(), untouched.clone()),
            (b"other".to_vec(), deleted.clone()),
        ] {
            let mut bad = proposed.clone();
            bad.push(invalid);
            assert!(prepare_successor_plan(
                &history,
                b,
                &[b],
                &[c],
                &records,
                &bad,
                &all_observations,
                100
            )
            .is_err());
        }
        fs::write(tmp.path().join("new"), b"local").unwrap();
        all_observations.insert(b"new".to_vec(), observe("new"));
        let replacement = prepare_successor_plan(
            &history,
            b,
            &[b],
            &[c],
            &records,
            &proposed,
            &all_observations,
            100,
        )?
        .unwrap();
        assert!(!replacement.paths[1].ready);
        assert_eq!(fs::read(tmp.path().join("new")).unwrap(), b"local");
        assert_eq!(fs::read(tmp.path().join("x")).unwrap(), b"recreated");
        assert_eq!(fs::read(tmp.path().join("y")).unwrap(), b"old");
        for extra in [b"x".as_slice(), b"x/child", b"../outside"] {
            let mut invalid = records.clone();
            invalid.push((extra.to_vec(), untouched.clone()));
            assert!(
                successor_plan_bases(&history, b, &[b], &[c], &invalid, &observations, 100)
                    .is_err()
            );
        }
        observations.insert(b"not-in-old-plan".to_vec(), Some(Observation::Absent));
        assert!(
            successor_plan_bases(&history, b, &[b], &[c], &records, &observations, 100).is_err()
        );
        Ok(())
    }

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
