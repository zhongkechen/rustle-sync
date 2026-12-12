// SPDX-License-Identifier: MPL-2.0

use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;

use anyhow::{ensure, Context, Result};
use rustix::fs::{self as unix, MemfdFlags, XattrFlags};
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
pub(super) struct StreamRules(Vec<(Vec<u8>, bool)>);

impl StreamRules {
    pub(super) fn read(root: &OpenDirectory) -> Result<Self> {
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
}

fn unavailable(err: Errno) -> bool {
    matches!(
        err,
        Errno::NOENT | Errno::NODATA | Errno::OPNOTSUPP | Errno::NOSYS | Errno::PERM
    )
}

fn attribute(file: &File, name: &[u8]) -> Result<Option<Vec<u8>>> {
    let name = std::ffi::OsStr::from_bytes(name);
    let count = match unix::fgetxattr_query(file, name) {
        Ok(count) if count > 0 => count,
        Ok(_) => return Ok(None),
        Err(error) if unavailable(error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(count <= MAX_XATTR, "extended attribute exceeds 64 KiB");
    let mut data = vec![0; count];
    match unix::fgetxattr(file, name, data.as_mut_slice()) {
        Ok(actual) if actual > 0 => {
            data.truncate(actual);
            Ok(Some(data))
        }
        Ok(_) => Ok(None),
        Err(error) if unavailable(error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn attribute_names(file: &File) -> Result<Vec<Vec<u8>>> {
    let count = match unix::flistxattr_query(file) {
        Ok(count) if count > 0 => count,
        Ok(_) => return Ok(Vec::new()),
        Err(error) if unavailable(error) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    ensure!(count <= MAX_XATTR, "extended attribute names exceed 64 KiB");
    let mut names = vec![0; count];
    let count = unix::flistxattr(file, names.as_mut_slice())?;
    Ok(names[..count]
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

fn data_file(data: &[u8]) -> Result<(File, Stamp)> {
    let mut file = File::from(unix::memfd_create("rustle-xattr", MemfdFlags::CLOEXEC)?);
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
    value: Option<Vec<u8>>,
    name: Vec<u8>,
}

impl Folder {
    fn read_attribute_path(&self, path: &RelativePath) -> Result<Option<(File, Vec<u8>)>> {
        let (attr, parent) = path
            .split_last()
            .context("invalid extended attribute path")?;
        ensure!(!parent.is_empty(), "extended attribute has no parent file");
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
        if let Some(current) = index.entries.get(&wire) {
            if !newer(entry, &current.entry, &self.key)? {
                return Ok(None);
            }
        }
        let path = read_path(self.key.logical(entry.field("main")?)?.field("path")?)?;
        let Some((parent, name)) = self.read_attribute_path(&path)? else {
            return Ok(None);
        };
        let before = stamp(&parent.metadata()?);
        let value = attribute(&parent, &name)?;
        Ok(Some(PendingAttribute {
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
            match unix::fsetxattr(&current.parent, name, &bytes, XattrFlags::empty()) {
                Ok(()) => (
                    Some(info),
                    Some(AttributeStamp::observed(current.before, &bytes)),
                ),
                Err(error) if unavailable(error) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        } else {
            match unix::fremovexattr(&current.parent, name) {
                Ok(()) | Err(Errno::NODATA) => (None, None),
                Err(error) if unavailable(error) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        };
        let after = stamp(&current.parent.metadata()?);
        let mut next = index.clone();
        if let Some(parent) = next
            .entries
            .get_mut(&current.wire[..current.wire.len() - 1])
        {
            if parent.stamp == Some(current.before) && current.before.same_file_content(after) {
                parent.stamp = Some(after);
            }
        }
        next.entries.insert(
            current.wire,
            Record {
                entry: current.entry,
                stamp: None,
                attribute_stamp,
                info,
            },
        );
        self.update(&mut index, next)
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
