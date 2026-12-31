// SPDX-License-Identifier: MPL-2.0

use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;

use anyhow::{ensure, Context, Result};
#[cfg(target_os = "linux")]
use rustix::fs::MemfdFlags;
use rustix::fs::{self as unix, XattrFlags};
use rustix::io::Errno;

use crate::bencode::{bytes, dict, int, Value};
use crate::crypto::{path_value, read_path, sha1, RelativePath};
use crate::transfer::{content_hash, make_info, Upload};

use super::{
    entry_path, newer, stamp, visible_name, wildcard, Folder, IgnoreRules, Index, OpenDirectory,
    Record, Scan, Stamp,
};

const MAX_XATTR: usize = 65536;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct AttributeStamp {
    dev: u64,
    ino: u64,
    digest: [u8; 20],
}

impl AttributeStamp {
    fn observed(parent: Stamp, value: &[u8]) -> Self {
        Self {
            dev: parent.dev,
            ino: parent.ino,
            digest: sha1(&[value]),
        }
    }

    pub(super) fn rebase_device(&mut self, old: u64, new: u64) {
        if self.dev == old {
            self.dev = new;
        }
    }

    pub(super) fn value(self) -> Result<Value> {
        Ok(Value::List(vec![
            bytes(b"xattr"),
            Value::Int(self.dev.try_into()?),
            Value::Int(self.ino.try_into()?),
            bytes(self.digest),
        ]))
    }

    pub(super) fn parse(value: &Value) -> Result<Self> {
        let fields = value.list()?;
        ensure!(
            fields.len() == 4 && fields[0].bytes()? == b"xattr",
            "invalid xattr fingerprint"
        );
        Ok(Self {
            dev: fields[1].int()?.try_into()?,
            ino: fields[2].int()?.try_into()?,
            digest: fields[3].bytes()?.try_into()?,
        })
    }
}

#[derive(Default)]
pub(crate) struct StreamRules(Vec<(Vec<u8>, bool)>);

impl StreamRules {
    pub(crate) fn read(root: &OpenDirectory) -> Result<Self> {
        let file = match root
            .child(b".sync", false)
            .and_then(|dir| dir.open_file(b"StreamsList"))
        {
            Ok(file) => file,
            Err(_) => return Ok(Self::default()),
        };
        let mut raw = Vec::new();
        file.take((MAX_XATTR + 1) as u64).read_to_end(&mut raw)?;
        ensure!(raw.len() <= MAX_XATTR, "StreamsList exceeds 64 KiB");
        let data = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
        let data = data.split(|&byte| byte == 0).next().unwrap_or_default();
        let rules = data
            .split(|&byte| matches!(byte, b'\n' | b'\r'))
            .filter(|line| !line.starts_with(b"#"))
            .filter_map(|line| {
                let line = line.trim_ascii();
                let excluded = line.starts_with(b"!");
                let pattern = line.strip_prefix(b"!").unwrap_or(line);
                (!pattern.is_empty()).then(|| (pattern.to_vec(), excluded))
            })
            .collect();
        Ok(Self(rules))
    }

    pub(super) fn includes(&self, name: &[u8]) -> bool {
        visible_name(name)
            && self
                .0
                .iter()
                .any(|(pattern, excluded)| !excluded && wildcard(name, pattern))
            && !self
                .0
                .iter()
                .any(|(pattern, excluded)| *excluded && wildcard(name, pattern))
    }

    pub(super) fn dormant(&self) -> bool {
        self.0.is_empty()
    }

    /// The CLI publisher shares the daemon's bounded allowlist and fd-based
    /// reads. It never enumerates attributes without explicit stream rules.
    pub(crate) fn selected_names(&self, file: &File) -> Result<Vec<Vec<u8>>> {
        if self.dormant() {
            return Ok(Vec::new());
        }
        let mut names = attribute_names(file)?;
        names.retain(|name| self.includes(name));
        names.sort();
        Ok(names)
    }

    pub(crate) fn publication_source(
        &self,
        file: &File,
        name: &[u8],
    ) -> Result<Option<(File, Stamp)>> {
        if !self.includes(name) {
            return Ok(None);
        }
        attribute(file, name)?
            .map(|value| data_file(&value))
            .transpose()
    }
}

fn is_missing_attr(err: Errno) -> bool {
    #[cfg(target_os = "macos")]
    {
        err == Errno::from_raw_os_error(libc::ENOATTR) || err == Errno::NODATA
    }
    #[cfg(not(target_os = "macos"))]
    {
        err == Errno::NODATA
    }
}

fn unavailable(err: Errno) -> bool {
    is_missing_attr(err)
        || matches!(
            err,
            Errno::NOENT | Errno::OPNOTSUPP | Errno::NOSYS | Errno::PERM
        )
}

#[derive(PartialEq, Eq)]
enum AttributeValue {
    Missing,
    Oversized,
    Value(Vec<u8>),
}

fn read_attribute(file: &File, name: &[u8]) -> Result<AttributeValue> {
    let name = std::ffi::OsStr::from_bytes(name);
    for _ in 0..3 {
        let count = match unix::fgetxattr_query(file, name) {
            Ok(count) if count > 0 => count,
            Ok(_) => return Ok(AttributeValue::Missing),
            Err(error) if unavailable(error) => return Ok(AttributeValue::Missing),
            Err(error) => return Err(error.into()),
        };
        if count > MAX_XATTR {
            return Ok(AttributeValue::Oversized);
        }
        let mut data = vec![0; count];
        match unix::fgetxattr(file, name, data.as_mut_slice()) {
            Ok(actual) if actual > 0 => {
                data.truncate(actual);
                return Ok(AttributeValue::Value(data));
            }
            Ok(_) => return Ok(AttributeValue::Missing),
            Err(Errno::RANGE) => continue,
            Err(error) if unavailable(error) => return Ok(AttributeValue::Missing),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(AttributeValue::Oversized)
}

fn attribute(file: &File, name: &[u8]) -> Result<Option<Vec<u8>>> {
    match read_attribute(file, name)? {
        AttributeValue::Value(data) => Ok(Some(data)),
        AttributeValue::Missing | AttributeValue::Oversized => Ok(None),
    }
}

/// Enumeration may omit names or fail on a mount that cannot currently expose xattrs.
pub(super) fn confirms_attribute_absence(
    root: &OpenDirectory,
    path: &RelativePath,
    query: &impl Fn(&File, &std::ffi::OsStr) -> rustix::io::Result<usize>,
) -> Result<bool> {
    let (attribute, parents) = path.split_last().context("missing attribute name")?;
    let (file_name, ancestors) = parents.split_last().context("missing attribute parent")?;
    let mut directory = None;
    for part in ancestors {
        match directory.as_ref().unwrap_or(root).child(part, false) {
            Ok(child) => directory = Some(child),
            Err(error) if super::missing_parent(&error) => return Ok(true),
            Err(error) => return Err(error),
        }
    }
    let directory = directory.as_ref().unwrap_or(root);
    if !directory
        .status(file_name)?
        .is_some_and(|status| status.is_file())
    {
        return Ok(true);
    }
    // A failed open (including a race with removal) is not a successful observation.
    let Ok(file) = directory.open_file(file_name) else {
        return Ok(false);
    };
    Ok(match query(&file, std::ffi::OsStr::from_bytes(attribute)) {
        Ok(0) => true,
        Err(error) => is_missing_attr(error),
        _ => false,
    })
}

fn attribute_names(file: &File) -> Result<Vec<Vec<u8>>> {
    for _ in 0..3 {
        let count = match unix::flistxattr_query(file) {
            Ok(count) if count > 0 => count,
            Ok(_) => return Ok(Vec::new()),
            Err(error) if unavailable(error) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        if count > MAX_XATTR {
            return Ok(Vec::new());
        }
        let mut names = vec![0; count];
        match unix::flistxattr(file, names.as_mut_slice()) {
            Ok(actual) => {
                return Ok(names[..actual]
                    .split(|&byte| byte == 0)
                    .filter(|name| !name.is_empty())
                    .map(<[u8]>::to_vec)
                    .collect());
            }
            Err(Errno::RANGE) => continue,
            Err(error) if unavailable(error) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Vec::new())
}

fn data_file(data: &[u8]) -> Result<(File, Stamp)> {
    #[cfg(target_os = "linux")]
    let mut file = File::from(unix::memfd_create("rustle-xattr", MemfdFlags::CLOEXEC)?);
    #[cfg(not(target_os = "linux"))]
    let mut file = tempfile::tempfile()?;
    file.write_all(data)?;
    let snapshot = stamp(&file.metadata()?);
    Ok((file, snapshot))
}

impl Scan<'_> {
    pub(super) fn attributes(
        &mut self,
        parent: &OpenDirectory,
        path: &RelativePath,
        name: &[u8],
    ) -> Result<()> {
        if self.streams.dormant() || path.len() >= 32 {
            return Ok(());
        }
        let file = parent.open_file(name)?;
        for attr in attribute_names(&file)? {
            if !self.streams.includes(&attr) {
                continue;
            }
            let Some(value) = attribute(&file, &attr)? else {
                continue;
            };
            let mut disk_path = path.clone();
            disk_path.push(attr);
            let wire = self.folder.key.wire_path(&disk_path);
            self.present.insert(wire.clone());
            let previous = self.index.entries.get(&wire);
            let key = &self.folder.key;
            let authorized = previous.filter(|record| {
                key.advanced
                    .as_ref()
                    .is_none_or(|advanced| advanced.verify(&record.entry).is_ok())
            });
            let parent_stamp = stamp(&file.metadata()?);
            let observation = AttributeStamp::observed(parent_stamp, &value);
            if authorized.is_some_and(|record| record.attribute_stamp == Some(observation)) {
                continue;
            }
            let (source, data_stamp) = data_file(&value)?;
            let info = make_info(&source, data_stamp, key)?;
            let hash = content_hash(&info, key)?;
            if let Some(record) = authorized {
                let main = key.logical(record.entry.field("main")?)?;
                if main.num("type")? == 5
                    && main.num("state")? == 1
                    && main.num("size")? == value.len() as i64
                    && main.data("hash")? == hash.as_slice()
                {
                    // Refresh the local observation without replacing valid signed history.
                    let mut next = record.clone();
                    next.attribute_stamp = Some(observation);
                    self.changes.insert(wire, next);
                    continue;
                }
            }
            let mut main = dict([
                ("path", path_value(&disk_path)),
                ("state", int(1)),
                ("type", int(5)),
                ("size", int(value.len())),
                ("hash", crate::bencode::bytes(hash)),
                (
                    "npieces",
                    int(info.data("pieces")?.len() / key.digest_size()),
                ),
            ]);
            self.folder
                .version(&mut main, previous, parent_stamp.mtime)?;
            self.changes.insert(
                wire,
                Record {
                    entry: key.sign(main)?,
                    stamp: None,
                    attribute_stamp: Some(observation),
                    info: Some(info),
                },
            );
        }
        Ok(())
    }
}

pub(crate) struct PendingAttribute {
    entry: Value,
    wire: RelativePath,
    parent: File,
    before: Stamp,
    value: AttributeValue,
    restoring: bool,
    name: Vec<u8>,
}

impl Folder {
    fn wants_ciphertext_stream(&self, entry: &Value, index: &Index) -> Result<bool> {
        let wire = entry_path(entry, &self.key)?;
        let main = entry.field("main")?;
        if self.key.kind != b'F'
            || !self.running()
            || !self.visible_on_volume(&wire)
            || (main.num("state")? == 1
                && !(1..=MAX_XATTR as i64).contains(&main.number_or("size", 0)?))
        {
            return Ok(false);
        }
        if let Some(prior) = index.entries.get(&wire) {
            if prior.entry.data("sig")? == entry.data("sig")? {
                let actual = crate::crypto::ciphertext_stream_path(&wire);
                let observed = super::open_share_file(&self.root, &actual)
                    .and_then(|file| Ok(stamp(&file.metadata()?)))
                    .ok();
                return Ok(
                    main.num("state")? == 1 && (prior.stamp.is_none() || prior.stamp != observed)
                );
            }
            return newer(entry, &prior.entry, &self.key);
        }
        Ok(true)
    }

    pub(crate) fn begin_ciphertext_stream(&self, entry: &Value) -> Result<bool> {
        self.wants_ciphertext_stream(entry, &self.index.lock().unwrap())
    }

    pub(crate) fn finish_ciphertext_stream(
        &self,
        entry: &Value,
        payload: Option<(Vec<u8>, Value)>,
    ) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        self.verify_bound_root()?;
        if !self.wants_ciphertext_stream(entry, &index)? {
            return Ok(());
        }
        let wire = entry_path(entry, &self.key)?;
        let actual = crate::crypto::ciphertext_stream_path(&wire);
        let (name, parents) = actual.split_last().context("missing stream path")?;
        let mut dir = OpenDirectory::root(&self.root)?;
        let mut missing = false;
        for part in parents {
            match dir.child(part, payload.is_some()) {
                Ok(child) => dir = child,
                Err(error) if error.downcast_ref::<Errno>() == Some(&Errno::NOENT) => {
                    missing = true;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        let (stamp, info) = if let Some((ciphertext, info)) = payload {
            ensure!(
                !missing && entry.field("main")?.num("size")? == ciphertext.len() as i64,
                "invalid ciphertext stream length"
            );
            if let Some(existing) = dir.status(name)? {
                ensure!(
                    existing.is_file(),
                    "ciphertext stream is not a regular file"
                );
            }
            dir.save(name, &ciphertext)?;
            let file = dir.open_file(name)?;
            (Some(stamp(&file.metadata()?)), Some(info))
        } else {
            if !missing {
                if let Some(status) = dir.status(name)? {
                    ensure!(status.is_file(), "ciphertext stream is not a regular file");
                    dir.remove_file(name)?;
                    dir.0.sync_all()?;
                }
            }
            (None, None)
        };
        self.record_entries(
            &mut index,
            vec![(
                wire,
                Record {
                    entry: entry.clone(),
                    stamp,
                    attribute_stamp: None,
                    info,
                },
            )],
            true,
        )
    }

    fn read_attribute_path(&self, path: &RelativePath) -> Result<Option<(File, Vec<u8>)>> {
        let (attr, parent) = path
            .split_last()
            .context("invalid extended attribute path")?;
        ensure!(!parent.is_empty(), "extended attribute has no parent file");
        if self.windows_names_enabled() && self.volume().unrepresentable_path(parent) {
            return Ok(None);
        }
        let root = OpenDirectory::root(&self.root)?;
        if !StreamRules::read(&root)?.includes(attr) || IgnoreRules::read(&root)?.excludes(parent) {
            return Ok(None);
        }
        let location = self
            .parent(&parent.to_vec(), false)
            .and_then(|(dir, name)| dir.open_file(name));
        match location {
            Ok(file) => Ok(Some((file, attr.clone()))),
            Err(error)
                if error.downcast_ref::<Errno>().is_some_and(|error| {
                    matches!(*error, Errno::NOENT | Errno::NOTDIR | Errno::LOOP)
                }) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn attribute_plan(&self, entry: &Value, index: &Index) -> Result<Option<PendingAttribute>> {
        if self.key.kind == b'F'
            || !self.active.load(Ordering::Acquire)
            || !self.extended_attributes
        {
            return Ok(None);
        }
        let wire = entry_path(entry, &self.key)?;
        let logical = self.key.logical(entry.field("main")?)?;
        if logical.num("state")? == 1 && logical.num("size").unwrap_or(0) > MAX_XATTR as i64 {
            return Ok(None);
        }
        let path = read_path(logical.field("path")?)?;
        let mut restoring = false;
        if let Some(current) = index.entries.get(&wire) {
            restoring = entry.data("sig")? == current.entry.data("sig")?
                && logical.num("state")? == 1
                && current.attribute_stamp.is_none()
                && self.wanted(index, &path[..path.len() - 1]);
            if !restoring && !newer(entry, &current.entry, &self.key)? {
                return Ok(None);
            }
        }
        let Some((parent, name)) = self.read_attribute_path(&path)? else {
            return Ok(None);
        };
        let before = stamp(&parent.metadata()?);
        let value = read_attribute(&parent, &name)?;
        if restoring && !matches!(value, AttributeValue::Missing) {
            return Ok(None);
        }
        Ok(Some(PendingAttribute {
            restoring,
            entry: entry.clone(),
            wire,
            parent,
            before,
            value,
            name,
        }))
    }

    pub(crate) fn begin_attribute(&self, entry: &Value) -> Result<Option<PendingAttribute>> {
        self.attribute_plan(entry, &self.index.lock().unwrap())
    }

    pub(crate) fn finish_attribute(
        &self,
        pending: PendingAttribute,
        payload: Option<(Vec<u8>, Value)>,
    ) -> Result<()> {
        let mut index = self.index.lock().unwrap();
        self.verify_bound_root()?;
        let Some(current) = self.attribute_plan(&pending.entry, &index)? else {
            return Ok(());
        };
        if current.before != pending.before || current.value != pending.value {
            return Ok(());
        }
        let name = std::ffi::OsStr::from_bytes(&current.name);
        let (info, attribute_stamp) = if let Some((bytes, info)) = payload {
            ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_XATTR,
                "invalid extended attribute length"
            );
            let flags = if current.restoring {
                XattrFlags::CREATE
            } else {
                XattrFlags::empty()
            };
            match unix::fsetxattr(&current.parent, name, &bytes, flags) {
                Ok(()) => (
                    Some(info),
                    Some(AttributeStamp::observed(current.before, &bytes)),
                ),
                Err(Errno::EXIST) if current.restoring => return Ok(()),
                Err(error) if unavailable(error) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        } else {
            match unix::fremovexattr(&current.parent, name) {
                Ok(()) => (None, None),
                Err(error) if is_missing_attr(error) => (None, None),
                Err(error) if unavailable(error) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        };
        let after = stamp(&current.parent.metadata()?);
        let mut updates = Vec::with_capacity(2);
        let parent_wire = &current.wire[..current.wire.len() - 1];
        if let Some(parent) = index.entries.get(parent_wire) {
            if parent.stamp == Some(current.before) && current.before.same_file_content(after) {
                let mut updated = parent.clone();
                updated.stamp = Some(after);
                updates.push((parent_wire.to_vec(), updated));
            }
        }
        updates.push((
            current.wire,
            Record {
                entry: current.entry,
                stamp: None,
                attribute_stamp,
                info,
            },
        ));
        self.record_entries(&mut index, updates, false)
    }

    pub(super) fn attribute_upload(&self, path: &RelativePath, record: &Record) -> Result<Upload> {
        ensure!(
            self.extended_attributes && self.key.kind != b'F',
            "extended attributes are disabled"
        );
        let (parent, name) = self
            .read_attribute_path(path)?
            .context("extended attribute is unavailable")?;
        let data = attribute(&parent, &name)?.context("extended attribute is unavailable")?;
        let (file, snapshot) = data_file(&data)?;
        let info = make_info(&file, snapshot, &self.key)?;
        Upload::new(file, snapshot, info, &record.entry, &self.key)
    }
}

use std::os::unix::ffi::OsStrExt;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ShareKey;
    use crate::folder::Preferences;
    use std::ffi::OsStr;
    use std::fs;

    #[test]
    fn failed_attribute_probe_does_not_publish_deletion() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("share");
        fs::create_dir_all(root.join(".sync"))?;
        fs::write(root.join(".sync/StreamsList"), b"user.fixture\n")?;
        fs::write(root.join("note"), b"unchanged")?;
        let file = File::open(root.join("note"))?;
        let name = OsStr::new("user.fixture");
        unix::fsetxattr(&file, name, b"metadata", XattrFlags::empty())?;
        let key = ShareKey::generate(Some(2), None)?;
        let index = tmp.path().join("index");
        let make_folder = || {
            Folder::new(
                root.clone(),
                ShareKey::parse(&key.text)?,
                index.clone(),
                [42; 20],
                true,
                Preferences::default(),
            )
        };
        let folder = make_folder()?;
        folder.scan()?;
        let path = vec![b"note".to_vec(), b"user.fixture".to_vec()];
        let original = folder.index.lock().unwrap().entries[&path].entry.clone();
        drop(folder);
        let folder = make_folder()?;

        // Simulate an enumeration that omits an attribute and a direct probe
        // that cannot establish absence. The subsequent real probe sees ENODATA.
        unix::fremovexattr(&file, name)?;
        fs::write(root.join("new-file"), b"alive")?;
        for observed in [
            Err(Errno::PERM),
            Err(Errno::OPNOTSUPP),
            Err(Errno::IO),
            Ok(8),
        ] {
            let queried = std::cell::Cell::new(false);
            folder.scan_with_attribute_query(|_, name| {
                assert_eq!(name, OsStr::new("user.fixture"));
                // The closure must be observed even if all test data is cached.
                queried.set(true);
                observed
            })?;
            assert!(queried.get());
            assert!(folder.index.lock().unwrap().entries[&path].entry == original);
        }
        assert!(folder
            .index
            .lock()
            .unwrap()
            .entries
            .contains_key(&vec![b"new-file".to_vec()]));
        folder.scan()?;
        assert_eq!(
            folder.index.lock().unwrap().entries[&path]
                .entry
                .field("main")?
                .num("state")?,
            2
        );
        Ok(())
    }

    #[test]
    fn oversized_attribute_is_skipped_without_failing_scan_or_deleting() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("share");
        fs::create_dir_all(root.join(".sync"))?;
        fs::write(
            root.join(".sync/StreamsList"),
            b"user.fixture\nuser.oversized\ncom.apple.ResourceFork\n",
        )?;
        fs::write(root.join("note"), b"file body")?;
        fs::write(root.join("sibling"), b"other file")?;
        let file = File::open(root.join("note"))?;
        unix::fsetxattr(
            &file,
            OsStr::new("user.fixture"),
            b"small",
            XattrFlags::empty(),
        )?;
        let key = ShareKey::generate(Some(2), None)?;
        let folder = Folder::new(
            root.clone(),
            ShareKey::parse(&key.text)?,
            tmp.path().join("index"),
            [43; 20],
            true,
            Preferences::default(),
        )?;
        folder.scan()?;
        let small_path = vec![b"note".to_vec(), b"user.fixture".to_vec()];
        let original = folder.index.lock().unwrap().entries[&small_path]
            .entry
            .clone();

        // An attribute that grows past MAX_XATTR must not be reported as deleted.
        unix::fremovexattr(&file, OsStr::new("user.fixture"))?;
        folder.scan_with_attribute_query(|_, _| Ok(MAX_XATTR + 1))?;
        assert!(folder.index.lock().unwrap().entries[&small_path].entry == original);

        // When the filesystem supports > 64 KiB xattrs (e.g. macOS APFS resource forks),
        // scanning skips the oversized attribute while indexing normal files and small xattrs.
        let large_name = if cfg!(target_os = "macos") {
            "com.apple.ResourceFork"
        } else {
            "user.oversized"
        };
        let oversized = vec![b'R'; MAX_XATTR + 4096];
        unix::fsetxattr(
            &file,
            OsStr::new("user.fixture"),
            b"small",
            XattrFlags::empty(),
        )?;
        if unix::fsetxattr(
            &file,
            OsStr::new(large_name),
            &oversized,
            XattrFlags::empty(),
        )
        .is_ok()
        {
            folder.scan()?;
            let entries = &folder.index.lock().unwrap().entries;
            assert!(entries.contains_key(&vec![b"note".to_vec()]));
            assert!(entries.contains_key(&vec![b"sibling".to_vec()]));
            assert!(entries.contains_key(&small_path));
            assert!(!entries.contains_key(&vec![b"note".to_vec(), large_name.as_bytes().to_vec()]));
        }
        Ok(())
    }
}
