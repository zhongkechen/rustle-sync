// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;

use anyhow::{ensure, Context, Result};
use rustix::fs as unix;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bencode::{int, Value};
use crate::crypto::{random, read_path, sha1, RelativePath};

use super::{
    rename_file_noclobber, stamp, Folder, IgnoreRules, Index, OpenDirectory, PlaceholderState,
    Record, RootIdentity, Stamp, INDEX_IMPORT_BATCH,
};

pub(super) const SUFFIX: &[u8] = b".rsls";
const PREVIOUS_SUFFIX: &[u8] = b".rustlelink";
const HEADER: &[u8] = b"Rustle Sync placeholder v1\nThe file is not on this device. Use Download in the Rustle Sync Web UI.\n";

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Preferences {
    pub(crate) selective: bool,
    pub(crate) placeholders: bool,
    pub(crate) legacy_placeholders: bool,
    pub(crate) ignore_symlinks: bool,
    pub(crate) searchlan: bool,
    pub(crate) searchdht: bool,
    pub(crate) usetracker: bool,
    pub(crate) relay: bool,
    pub(crate) usehosts: bool,
    pub(crate) deletetotrash: bool,
    #[serde(rename = "override")]
    pub(crate) overwrite: bool,
    pub(crate) paused: bool,
    pub(crate) transferpriority: u8,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            selective: false,
            placeholders: false,
            legacy_placeholders: false,
            ignore_symlinks: false,
            searchlan: false,
            searchdht: false,
            usetracker: false,
            relay: false,
            usehosts: true,
            deletetotrash: true,
            overwrite: false,
            paused: false,
            transferpriority: 0,
        }
    }
}

impl Preferences {
    pub(crate) fn update(&self, input: &serde_json::Value) -> Result<Self> {
        let mut data = serde_json::to_value(self)?;
        let fields = data.as_object_mut().context("invalid folder preferences")?;
        let input = input
            .as_object()
            .context("preferences must be a JSON object")?;
        for (name, value) in input {
            if let Some(field) = fields.get_mut(name) {
                *field = value.clone();
            }
        }
        for (name, alias) in [
            ("searchlan", "search_lan"),
            ("searchdht", "use_dht"),
            ("usetracker", "use_tracker"),
            ("relay", "use_relay_server"),
        ] {
            if !input.contains_key(name) {
                if let Some(value) = input.get(alias) {
                    fields.insert(name.into(), value.clone());
                }
            }
        }
        let next: Self = serde_json::from_value(data)?;
        ensure!(next.transferpriority < 5, "invalid transfer priority");
        Ok(next)
    }
}

fn marker_suffix(name: &[u8]) -> bool {
    name.ends_with(SUFFIX) || name.ends_with(PREVIOUS_SUFFIX)
}

pub(super) fn read_marker(parent: &OpenDirectory, name: &[u8]) -> Option<([u8; 64], Stamp)> {
    if !marker_suffix(name) {
        return None;
    }
    read_marker_file(&parent.open_file(name).ok()?, name)
}

/// Recognize only a complete managed marker on the already-open source.
pub(crate) fn read_marker_file(file: &File, name: &[u8]) -> Option<([u8; 64], Stamp)> {
    const LENGTH: usize = HEADER.len() + 65;
    if !marker_suffix(name) {
        return None;
    }
    let before = stamp(&file.metadata().ok()?);
    if before.size != LENGTH as u64 {
        return None;
    }
    let mut data = [0; LENGTH];
    file.read_exact_at(&mut data, 0).ok()?;
    if !data.starts_with(HEADER)
        || data.last() != Some(&b'\n')
        || before != stamp(&file.metadata().ok()?)
    {
        return None;
    }
    let tag: [u8; 64] = data[HEADER.len()..LENGTH - 1].try_into().ok()?;
    tag.iter()
        .all(|&byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        .then_some((tag, before))
}

fn marker_name(path: &RelativePath) -> RelativePath {
    let mut marker = path.clone();
    marker.last_mut().unwrap().extend(SUFFIX);
    marker
}

fn parent_present(
    root: &OpenDirectory,
    cache: &mut HashMap<RelativePath, bool>,
    parent: &[Vec<u8>],
) -> bool {
    if parent.is_empty() {
        return true;
    }
    if let Some(&present) = cache.get(parent) {
        return present;
    }
    if parent.len() > 1 && !parent_present(root, cache, &parent[..parent.len() - 1]) {
        cache.insert(parent.to_vec(), false);
        return false;
    }
    let mut directory = None;
    let mut present = true;
    for part in parent {
        match directory.as_ref().unwrap_or(root).child(part, false) {
            Ok(child) => directory = Some(child),
            Err(_) => {
                present = false;
                break;
            }
        }
    }
    cache.insert(parent.to_vec(), present);
    present
}

impl Folder {
    fn marker_tag_for(&self, id: &str) -> [u8; 64] {
        let mut digest = Sha256::new();
        digest.update(self.peer);
        digest.update(b":");
        digest.update(id.as_bytes());
        hex::encode(digest.finalize())
            .into_bytes()
            .try_into()
            .unwrap()
    }

    fn marker_tag(&self) -> [u8; 64] {
        match &self.stored {
            Some(stored) => self.marker_tag_for(&stored.id),
            None => self.marker_tag_for(&hex::encode(&self.key.share)),
        }
    }

    pub(super) fn remove_owned_marker(&self, path: &RelativePath) -> Result<()> {
        if !path.last().is_some_and(|name| name.ends_with(SUFFIX)) {
            return Ok(());
        }
        let (parent, name) = match self.parent(path, false) {
            Ok(location) => location,
            Err(_) => return Ok(()),
        };
        if let Some((tag, expected)) = read_marker(&parent, name) {
            if (tag == self.marker_tag()
                || tag == self.marker_tag_for(&hex::encode(&self.key.share)))
                && parent.status(name)?.as_ref().map(stamp) == Some(expected)
            {
                match unix::unlinkat(&parent.0, OsStr::from_bytes(name), unix::AtFlags::empty()) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    fn create_marker(&self, path: &RelativePath) -> Result<()> {
        let (parent, name) = self.parent(path, false)?;
        if parent.status(name)?.is_some() || name.len() > 255 {
            return Ok(());
        }
        let mut temporary = parent.create_temp(".rustle-sync-")?;
        temporary.write_all(HEADER)?;
        temporary.write_all(&self.marker_tag())?;
        temporary.write_all(b"\n")?;
        match temporary.persist_noclobber(&parent, name) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn remove_deleted_placeholder(&self, path: &RelativePath) {
        let _ = self.remove_owned_marker(&marker_name(path));
    }

    pub(crate) fn refresh_markers(&self, cleanup: bool) -> Result<()> {
        let index = self.index.lock().unwrap();
        self.placeholders(&index, cleanup)
    }

    pub(crate) fn refresh_markers_if_needed(&self) -> Result<()> {
        let index = self.index.lock().unwrap();
        self.placeholders_if_needed(&index)
    }

    pub(super) fn reconcile_scan_markers(&self, index: &Index) -> Result<()> {
        let preferences = self.preferences();
        if preferences.selective && preferences.placeholders {
            // Local removal, a collision, or a failed write need not change
            // the share index or settings. Normal scans must retry creation.
            self.placeholders(index, false)
        } else {
            self.placeholders_if_needed(index)
        }
    }

    fn placeholders_if_needed(&self, index: &Index) -> Result<()> {
        let preferences = self.preferences();
        let root = OpenDirectory::root(&self.root)?;
        let ignore_digest = super::sync_file_digest(&root, b"IgnoreList")?;
        let state = PlaceholderState {
            generation: index.generation,
            selective: preferences.selective,
            placeholders: preferences.placeholders,
            ignore_digest,
        };
        if self.placeholder_state.lock().unwrap().as_ref() == Some(&state) {
            return Ok(());
        }
        self.placeholders(index, false)
    }

    pub(super) fn placeholders(&self, index: &Index, cleanup: bool) -> Result<()> {
        let preferences = self.preferences();
        let enable = !cleanup && preferences.selective && preferences.placeholders;
        let root = OpenDirectory::root(&self.root)?;
        let ignore_digest = super::sync_file_digest(&root, b"IgnoreList")?;
        let rules = IgnoreRules::read(&root)?;
        let mut parents = HashMap::new();
        for record in index.entries.values() {
            let logical = self.key.logical(record.entry.field("main")?)?;
            let kind = logical.num("type")?;
            if kind == 5 {
                continue;
            }
            let path = read_path(logical.field("path")?)?;
            if self.volume().unrepresentable_path(&path) {
                continue;
            }
            if !parent_present(&root, &mut parents, &path[..path.len() - 1]) {
                continue;
            }
            let marker = marker_name(&path);
            if kind != 1 {
                // A directory or symlink can replace a file in a single scan.
                let _ = self.remove_owned_marker(&marker);
                continue;
            }
            let collision = self.key.wire_path(&marker);
            let same_name = index.entries.get(&collision).is_some_and(|entry| {
                entry
                    .entry
                    .field("main")
                    .and_then(|main| main.num("state"))
                    .ok()
                    == Some(1)
            });
            let desired = enable
                && !same_name
                && !rules.excludes(&path)
                && logical.num("state")? == 1
                && record.stamp.is_none()
                && !self.wanted(index, &path);
            if desired {
                // A missing parent, permissions or an incompatible filesystem
                // cannot prevent the rest of the share from synchronizing.
                let _ = self.create_marker(&marker);
            } else {
                let _ = self.remove_owned_marker(&marker);
            }
        }
        let state = PlaceholderState {
            generation: index.generation,
            selective: preferences.selective,
            placeholders: preferences.placeholders,
            ignore_digest,
        };
        *self.placeholder_state.lock().unwrap() = (!cleanup).then_some(state);
        Ok(())
    }

    pub(super) fn wanted(&self, index: &Index, path: &[Vec<u8>]) -> bool {
        Self::wanted_with_selection(index, path, self.preferences().selective)
    }

    pub(super) fn wanted_with_selection(index: &Index, path: &[Vec<u8>], selective: bool) -> bool {
        if !selective {
            return true;
        }
        // A direct selection can override its parent's exclusion without
        // opting the other children in. An exclusion wins an exact tie.
        for len in (1..=path.len()).rev() {
            let prefix = &path[..len];
            if index.excluded.contains(prefix) {
                return false;
            }
            if index.selected.contains(prefix) {
                return true;
            }
        }
        false
    }

    pub(crate) fn selected(&self, path: &[Vec<u8>]) -> bool {
        self.wanted(&self.index.lock().unwrap(), path)
    }

    /// Enter selective mode without evicting the files already synchronized.
    /// Replace any previous selection rather than selecting directories, since a
    /// directory selection would also download future, never-observed children.
    pub(crate) fn seed_selection_from_observations(&self, preferences: &Preferences) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        let root = OpenDirectory::root(&self.root)?;
        let rules = IgnoreRules::read(&root)?;
        let mut selected = std::collections::BTreeSet::new();
        for record in index.entries.values() {
            if record.stamp.is_none() {
                continue;
            }
            let logical = self.key.logical(record.entry.field("main")?)?;
            if logical.num("type")? != 1 || logical.num("state")? != 1 {
                continue;
            }
            let path = read_path(logical.field("path")?)?;
            if path.iter().all(|part| {
                super::visible_name(part)
                    && !(preferences.legacy_placeholders && part.ends_with(SUFFIX))
            }) && !rules.excludes(&path)
            {
                selected.insert(path);
            }
        }
        if index.selected != selected || !index.excluded.is_empty() {
            let mut next = index.clone();
            next.selected = selected;
            next.excluded.clear();
            self.update(&mut index, next)?;
        }
        Ok(())
    }

    /// Deselecting a directory evicts only its observed, unchanged regular
    /// descendants. Commit the local absence before touching the disk, so a
    /// crash after any unlink cannot publish a signed deletion on restart.
    fn evict_directory(&self, index: &mut Index, path: &RelativePath) -> Result<()> {
        let root = OpenDirectory::root(&self.root)?;
        let identity = root.identity()?;
        let preferences = self.preferences();
        let rules = IgnoreRules::read(&root)?;
        let mut next = index.clone();
        next.selected
            .retain(|candidate| !candidate.starts_with(path));
        next.excluded.insert(path.clone());
        let mut candidates = Vec::new();
        for (wire, record) in &index.entries {
            let Some(snapshot) = record.stamp else {
                continue;
            };
            let logical = self.key.logical(record.entry.field("main")?)?;
            if logical.num("type")? != 1 || logical.num("state")? != 1 {
                continue;
            }
            let disk = read_path(logical.field("path")?)?;
            if !disk.starts_with(path)
                || !disk.iter().all(|part| {
                    super::visible_name(part)
                        && !(preferences.legacy_placeholders && part.ends_with(SUFFIX))
                })
                || rules.excludes(&disk)
            {
                continue;
            }
            // Missing parents or changed files are not eviction candidates.
            let Ok((parent, name)) = self.parent(&disk, false) else {
                continue;
            };
            let Some(status) = parent.status(name)? else {
                continue;
            };
            if !status.is_file() || stamp(&status) != snapshot {
                continue;
            }
            ensure!(
                root.identity()? == OpenDirectory::root(&self.root)?.identity()?,
                "shared root changed before directory eviction"
            );
            self.archive_existing(&parent, &disk, &status, "evict")?;
            // Only clear local observations; retain the original signature.
            let local = next
                .entries
                .get_mut(wire)
                .context("missing eviction record")?;
            local.stamp = None;
            local.attribute_stamp = None;
            local.info = None;
            for (child, item) in next.entries.range_mut(wire.clone()..) {
                if !child.starts_with(wire) {
                    break;
                }
                if child.len() == wire.len() + 1 {
                    item.attribute_stamp = None;
                }
            }
            candidates.push((disk, snapshot));
        }
        ensure!(
            identity == OpenDirectory::root(&self.root)?.identity()?,
            "shared root changed before directory eviction"
        );
        self.update(index, next)?;
        for (disk, snapshot) in candidates {
            ensure!(
                identity == OpenDirectory::root(&self.root)?.identity()?,
                "shared root changed during directory eviction"
            );
            let Ok((parent, name)) = self.parent(&disk, false) else {
                continue;
            };
            if !parent
                .status(name)?
                .is_some_and(|status| status.is_file() && stamp(&status) == snapshot)
            {
                // The original bytes may have been replaced by a local edit
                // while the index was committed. Leave it for the next scan.
                continue;
            }
            let backup = format!(".rustle-sync-{}.evicted", hex::encode(random::<12>()));
            unix::renameat(&parent.0, OsStr::from_bytes(name), &parent.0, &backup)?;
            let result = (|| -> Result<()> {
                let staged = parent
                    .status(backup.as_bytes())?
                    .context("staged file missing")?;
                ensure!(
                    staged.is_file() && stamp(&staged).same_file_content(snapshot),
                    "selected file changed during directory eviction"
                );
                ensure!(
                    identity == OpenDirectory::root(&self.root)?.identity()?,
                    "shared root changed during directory eviction"
                );
                let observed = stamp(&staged);
                parent.0.sync_all()?;
                ensure!(
                    parent
                        .status(backup.as_bytes())?
                        .map(|status| stamp(&status))
                        == Some(observed),
                    "staged file changed during directory eviction"
                );
                parent.remove_file(backup.as_bytes())?;
                parent.0.sync_all()?;
                Ok(())
            })();
            if let Err(error) = result {
                // Never clobber a newly created file. If it cannot be
                // restored, keep the hidden backup for manual recovery.
                if parent.status(backup.as_bytes()).ok().flatten().is_some() {
                    if rename_file_noclobber(
                        &parent.0,
                        OsStr::new(&backup),
                        &parent.0,
                        OsStr::from_bytes(name),
                    )
                    .is_ok()
                    {
                        let _ = parent.0.sync_all();
                    } else {
                        log::warn!("Unable to restore staged eviction; backup retained");
                    }
                }
                return Err(error);
            }
        }
        self.placeholders(index, false)
    }

    pub(crate) fn select(&self, id: &str, download: bool, propagate: bool) -> Result<bool> {
        ensure!(
            self.preferences().selective,
            "file selection requires a connected selective share"
        );
        ensure!(
            !propagate || download || self.key.can_write(),
            "deleting for all peers requires a writable share"
        );
        let mut index = self.index.lock().unwrap();
        let mut matching = None;
        for (wire, record) in &index.entries {
            let main = self.key.logical(record.entry.field("main")?)?;
            if main.num("state")? != 1 {
                continue;
            }
            let path = read_path(main.field("path")?)?;
            if hex::encode(sha1(&[&path.join(&b'/')])) == id {
                matching = Some((wire.clone(), path, record.clone(), main));
                break;
            }
        }
        let Some((wire, path, record, logical)) = matching else {
            return Ok(false);
        };
        if !download && !propagate && logical.num("type")? == 2 {
            self.evict_directory(&mut index, &path)?;
            return Ok(true);
        }
        let removal_identity = if propagate {
            ensure!(
                !download && logical.num("type")? == 1 && record.stamp.is_some(),
                "removal requires a complete observed regular file"
            );
            let root = OpenDirectory::root(&self.root)?;
            let stored = self.stored.as_ref().context("missing persisted folder")?;
            let store = crate::daemon::sqlite_store::SqliteStore::open(&stored.state)?;
            let expected = RootIdentity::from_config(store.folder_config(&stored.id)?.as_ref())?;
            let identity = root.root_identity()?;
            ensure!(
                expected.is_some_and(|prior| prior.accepts(identity)),
                "shared root identity could not be verified"
            );
            ensure!(
                !IgnoreRules::read(&root)?.excludes(&path),
                "selected path is ignored"
            );
            ensure!(
                !self
                    .partial_sources(&index)?
                    .iter()
                    .any(|(partial, _)| partial == &wire),
                "removal requires a complete observed file"
            );
            Some(identity)
        } else {
            None
        };
        let mut next = index.clone();
        let mut moved = None;
        if download {
            next.excluded.remove(&path);
            next.selected.insert(path.clone());
        } else {
            next.selected
                .retain(|candidate| !candidate.starts_with(&path));
            next.excluded.insert(path.clone());
            if logical.num("type")? == 1 {
                if let Some(snapshot) = record.stamp {
                    let (parent, name) = self.parent(&path, false)?;
                    let status = parent.status(name)?.context("selected file is missing")?;
                    ensure!(
                        status.is_file() && stamp(&status) == snapshot,
                        "selected file changed before eviction"
                    );
                    self.archive_existing(
                        &parent,
                        &path,
                        &status,
                        if propagate { "delete" } else { "evict" },
                    )?;
                    if propagate {
                        ensure!(
                            parent.status(name)?.is_some_and(
                                |status| status.is_file() && stamp(&status) == snapshot
                            ),
                            "selected file changed before removal"
                        );
                    }
                    let mut entry = record.entry.clone();
                    if propagate {
                        let mut deleted = logical.clone();
                        self.version(&mut deleted, Some(&record), super::now())?;
                        deleted.put("state", int(2));
                        entry = self.key.sign(deleted)?;
                    }
                    if !propagate {
                        // Type 5 rows are separate from their parent file. Clear
                        // their observations atomically with the local eviction.
                        for (child, item) in next.entries.range_mut(wire.clone()..) {
                            if !child.starts_with(&wire) {
                                break;
                            }
                            if child.len() == wire.len() + 1 {
                                item.attribute_stamp = None;
                            }
                        }
                    }
                    let backup = format!(".rustle-sync-{}.evicted", hex::encode(random::<12>()));
                    unix::renameat(&parent.0, OsStr::from_bytes(name), &parent.0, &backup)?;
                    moved = Some((parent, backup, name.to_vec()));
                    next.entries.insert(
                        wire,
                        Record {
                            entry,
                            stamp: None,
                            attribute_stamp: None,
                            info: None,
                        },
                    );
                }
            }
        }
        let mut staged_stamp = None;
        let result = (|| {
            if propagate {
                if let Some((parent, backup, _)) = &moved {
                    let status = parent
                        .status(backup.as_bytes())?
                        .context("staged file is missing")?;
                    ensure!(
                        status.is_file()
                            && record
                                .stamp
                                .is_some_and(|snapshot| stamp(&status).same_file_content(snapshot)),
                        "selected file changed during removal"
                    );
                    ensure!(
                        removal_identity == Some(OpenDirectory::root(&self.root)?.root_identity()?),
                        "shared root identity changed during removal"
                    );
                    staged_stamp = Some(stamp(&status));
                    parent.0.sync_all()?;
                }
            }
            self.update(&mut index, next)
        })();
        if let Err(error) = result {
            if let Some((parent, backup, name)) = moved {
                if propagate {
                    // Do not overwrite a concurrently recreated file. If
                    // restoration fails, retain the backup for recovery.
                    if rename_file_noclobber(
                        &parent.0,
                        OsStr::new(&backup),
                        &parent.0,
                        OsStr::from_bytes(&name),
                    )
                    .is_ok()
                    {
                        let _ = parent.0.sync_all();
                    } else {
                        log::warn!("Unable to restore staged removal; backup retained");
                    }
                } else {
                    unix::renameat(&parent.0, &backup, &parent.0, OsStr::from_bytes(&name))?;
                }
            }
            return Err(error);
        }
        if let Some((parent, backup, _)) = moved {
            if propagate {
                let cleanup = (|| -> Result<()> {
                    ensure!(
                        staged_stamp.is_some()
                            && parent
                                .status(backup.as_bytes())?
                                .map(|status| stamp(&status))
                                == staged_stamp,
                        "staged file changed during removal"
                    );
                    parent.remove_file(backup.as_bytes())?;
                    parent.0.sync_all()?;
                    Ok(())
                })();
                if cleanup.is_err() {
                    log::warn!("Unable to clean up committed removal backup");
                }
            } else {
                parent.remove_file(backup.as_bytes())?;
            }
        }
        let markers = self.placeholders(&index, false);
        if propagate {
            if markers.is_err() {
                log::warn!("Post-commit removal cleanup failed");
            }
        } else {
            markers?;
        }
        drop(index);
        if download && logical.num("type")? == 1 && logical.number_or("size", 0)? == 0 {
            self.apply_without_data(&record.entry)?;
        }
        Ok(true)
    }

    #[cfg(test)]
    pub(crate) fn index_unselected_batch(
        &self,
        entries: &[&Value],
        refresh_placeholders: bool,
    ) -> Result<Vec<bool>> {
        self.index_unselected_batch_with_remote_live(entries, refresh_placeholders, None)
    }

    pub(crate) fn index_unselected_batch_with_remote_live(
        &self,
        entries: &[&Value],
        refresh_placeholders: bool,
        remote_live: Option<&BTreeSet<RelativePath>>,
    ) -> Result<Vec<bool>> {
        let mut handled = vec![false; entries.len()];
        for (batch, result) in entries
            .chunks(INDEX_IMPORT_BATCH)
            .zip(handled.chunks_mut(INDEX_IMPORT_BATCH))
        {
            // Drop the index guard after each committed batch. Concurrent
            // management requests can change selection before the next one.
            self.index_unselected_chunk(batch, result, remote_live)?;
        }
        if refresh_placeholders && handled.iter().any(|&handled| handled) {
            self.refresh_markers_if_needed()?;
        }
        Ok(handled)
    }

    fn index_unselected_chunk(
        &self,
        entries: &[&Value],
        handled: &mut [bool],
        remote_live: Option<&BTreeSet<RelativePath>>,
    ) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        if !self.running() || !self.preferences().selective {
            return Ok(());
        }
        self.verify_bound_root()?;
        let rules = if self.key.kind == b'F' {
            IgnoreRules::default()
        } else {
            IgnoreRules::read(&OpenDirectory::root(&self.root)?)?
        };
        let mut updates: Vec<(RelativePath, Record)> = Vec::new();
        let mut pending: HashSet<RelativePath> = HashSet::new();
        for (slot, entry) in entries.iter().enumerate() {
            if !pending.is_empty() {
                if let Ok(wire) = super::entry_path(entry, &self.key) {
                    if pending.contains(&wire) {
                        self.record_entries(&mut index, std::mem::take(&mut updates), true)?;
                        pending.clear();
                    }
                }
            }
            let Some(mut plan) = self.plan_with_rules(entry, &index, Some(&rules), remote_live)?
            else {
                continue;
            };
            if self.wanted(&index, &plan.disk_path)
                || index
                    .entries
                    .get(&plan.wire_path)
                    .is_some_and(|existing| existing.stamp.is_some())
            {
                continue;
            }
            // Availability describes the local copy and is not part of the signature.
            plan.entry.put("have", int(0));
            pending.insert(plan.wire_path.clone());
            updates.push((
                plan.wire_path,
                Record {
                    entry: plan.entry,
                    stamp: None,
                    attribute_stamp: None,
                    info: None,
                },
            ));
            handled[slot] = true;
        }
        self.record_entries(&mut index, updates, true)
    }
}
