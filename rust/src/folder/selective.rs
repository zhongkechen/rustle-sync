// SPDX-License-Identifier: MPL-2.0

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;

use anyhow::{ensure, Context, Result};
use rustix::fs as unix;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bencode::{int, Value};
use crate::crypto::{random, read_path, sha1, RelativePath};

use super::{stamp, Folder, IgnoreRules, Index, OpenDirectory, Record, Stamp};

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

pub(super) fn read_marker(parent: &OpenDirectory, name: &[u8]) -> Option<([u8; 64], Stamp)> {
    const LENGTH: usize = HEADER.len() + 65;
    if !name.ends_with(SUFFIX) && !name.ends_with(PREVIOUS_SUFFIX) {
        return None;
    }
    let file = parent.open_file(name).ok()?;
    let before = stamp(&file.metadata().ok()?);
    if before.size != LENGTH as u64 {
        return None;
    }
    let mut data = [0; LENGTH];
    (&file).read_exact(&mut data).ok()?;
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
        let mut temporary = tempfile::Builder::new()
            .prefix(".rustle-sync-")
            .tempfile_in(parent.proc_path())?;
        temporary.write_all(HEADER)?;
        temporary.write_all(&self.marker_tag())?;
        temporary.write_all(b"\n")?;
        match temporary.persist_noclobber(parent.path(name)) {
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

    pub(super) fn placeholders(&self, index: &Index, cleanup: bool) -> Result<()> {
        self.placeholders_for(index, cleanup, index.entries.values())
    }

    pub(super) fn refresh_path_marker(&self, index: &Index, path: &RelativePath) -> Result<()> {
        let primary = self.key.wire_path(path);
        let mut base = path.clone();
        let collision = base
            .last_mut()
            .and_then(|name| {
                let stem = name.strip_suffix(SUFFIX)?;
                if !super::safe_component(stem) {
                    return None;
                }
                name.truncate(stem.len());
                Some(())
            })
            .map(|()| self.key.wire_path(&base));
        let candidates = std::iter::once(primary).chain(collision);
        self.placeholders_for(
            index,
            false,
            candidates.filter_map(|wire| index.entries.get(&wire)),
        )
    }

    fn placeholders_for<'a>(
        &self,
        index: &Index,
        cleanup: bool,
        records: impl IntoIterator<Item = &'a Record>,
    ) -> Result<()> {
        let preferences = self.preferences();
        let enable = !cleanup && preferences.selective && preferences.placeholders;
        let root = OpenDirectory::root(&self.root)?;
        let rules = IgnoreRules::read(&root)?;
        for record in records {
            let logical = self.key.logical(record.entry.field("main")?)?;
            let kind = logical.num("type")?;
            if kind == 5 {
                continue;
            }
            let path = read_path(logical.field("path")?)?;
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
        Ok(())
    }

    pub(super) fn wanted(&self, index: &Index, path: &[Vec<u8>]) -> bool {
        !self.preferences().selective
            || index
                .selected
                .iter()
                .any(|include| path.starts_with(include))
                && !index
                    .excluded
                    .iter()
                    .any(|exclude| path.starts_with(exclude))
    }

    pub(crate) fn selected(&self, path: &[Vec<u8>]) -> bool {
        self.wanted(&self.index.lock().unwrap(), path)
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
        if let Err(error) = self.update(&mut index, next) {
            if let Some((parent, backup, name)) = moved {
                unix::renameat(&parent.0, &backup, &parent.0, OsStr::from_bytes(&name))?;
            }
            return Err(error);
        }
        if let Some((parent, backup, _)) = moved {
            fs::remove_file(parent.path(backup.as_bytes()))?;
        }
        self.placeholders(&index, false)?;
        drop(index);
        if download && logical.num("type")? == 1 && logical.number_or("size", 0)? == 0 {
            self.apply_without_data(&record.entry)?;
        }
        Ok(true)
    }

    pub(crate) fn index_unselected(&self, entry: &Value) -> Result<bool> {
        let mut index = self.index.lock().unwrap();
        let Some(plan) = self.plan(entry, &index)? else {
            return Ok(false);
        };
        if self.wanted(&index, &plan.disk_path)
            || index
                .entries
                .get(&plan.wire_path)
                .is_some_and(|existing| existing.stamp.is_some())
        {
            return Ok(false);
        }
        let mut plan = plan;
        // Availability describes the local copy and is not part of the signature.
        plan.entry.put("have", int(0));
        let path = plan.disk_path.clone();
        self.record(&mut index, plan, None, None)?;
        self.refresh_path_marker(&index, &path)?;
        Ok(true)
    }
}
