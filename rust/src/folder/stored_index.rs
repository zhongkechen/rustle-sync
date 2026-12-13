// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};

use crate::bencode::{bytes, decode, encode, Value};
use crate::crypto::ShareKey;
use crate::daemon::sqlite_store::{FileRow, SqliteStore, StoredFingerprint};

use super::{
    entry_path, open_share_file, share_file_status, streams::AttributeStamp, Index, Record, Stamp,
};

#[derive(Clone)]
pub(crate) struct StoredIndex {
    pub(crate) state: PathBuf,
    pub(crate) id: String,
}

pub(super) fn encode_stamp(s: Stamp) -> Result<Vec<u8>> {
    let full_ns = |seconds: i64, remainder: i64| -> Result<_> {
        seconds
            .checked_mul(1_000_000_000)
            .and_then(|n| n.checked_add(remainder))
            .context("file timestamp overflow")
    };
    StoredFingerprint {
        dev: s.dev,
        ino: s.ino,
        size: s.size,
        mtime_ns: full_ns(s.mtime, s.mtime_ns)?,
        ctime_ns: full_ns(s.ctime, s.ctime_ns)?,
    }
    .encode()
}

impl StoredIndex {
    pub(super) fn load(&self, root: &Path, key: &ShareKey) -> Result<Index> {
        let store = SqliteStore::open(&self.state)?;
        let public = store
            .setting::<String>(&format!("public:{}", self.id))?
            .map(|text| {
                key.verify_public(&hex::decode(text)?)
                    .context("invalid Python public key")
            })
            .transpose()?
            .or_else(|| key.signer.as_ref().map(|s| s.verifying_key()));
        let mut entries = std::collections::BTreeMap::new();
        for row in store.files(&self.id)? {
            let entry = decode(&row.entry)?;
            key.verify_entry(public.as_ref(), &entry)?;
            let path = entry_path(&entry, key)?;
            ensure!(
                path.join(&b'/') == row.path,
                "Python file index path mismatch"
            );
            let logical = key.logical(entry.field("main")?)?;
            let kind = logical.num("type")?;
            let disk_path = crate::crypto::read_path(logical.field("path")?)?;
            let stamp = row
                .stamp
                .as_deref()
                .filter(|_| kind != 5)
                .map(|raw| -> Result<_> {
                    if kind == 2 || kind == 3 {
                        let value = decode(raw)?;
                        let parts = value.list()?;
                        ensure!(parts.len() == 3, "invalid directory or symlink fingerprint");
                        let mode = if kind == 2 {
                            parts[2].int()?.try_into()?
                        } else {
                            ensure!(
                                parts[2].bytes()? == logical.data("link")?,
                                "symlink fingerprint differs from manifest"
                            );
                            0o120777
                        };
                        return Ok(Stamp {
                            dev: parts[0].int()?.try_into()?,
                            ino: parts[1].int()?.try_into()?,
                            size: 0,
                            mode,
                            mtime: 0,
                            mtime_ns: 0,
                            ctime: 0,
                            ctime_ns: 0,
                        });
                    }
                    let f = StoredFingerprint::decode(raw)?;
                    let mode = share_file_status(root, &disk_path)
                        .ok()
                        .flatten()
                        .filter(|status| status.is_file())
                        .map_or(0, |meta| std::os::unix::fs::MetadataExt::mode(&meta));
                    Ok(Stamp {
                        dev: f.dev,
                        ino: f.ino,
                        size: f.size,
                        mode,
                        mtime: f.mtime_ns.div_euclid(1_000_000_000),
                        mtime_ns: f.mtime_ns.rem_euclid(1_000_000_000),
                        ctime: f.ctime_ns.div_euclid(1_000_000_000),
                        ctime_ns: f.ctime_ns.rem_euclid(1_000_000_000),
                    })
                })
                .transpose()?;
            let attribute_stamp = if kind == 5 {
                row.stamp
                    .as_deref()
                    .map(|raw| -> Result<_> {
                        let value = decode(raw)?;
                        if value.list()?.len() == 5 {
                            // Early Rust writers used the parent file fingerprint. Do not
                            // infer deletion from it; the next observation will normalize it.
                            StoredFingerprint::decode(raw)?;
                            return Ok(None);
                        }
                        Ok(Some(AttributeStamp::parse(&value)?))
                    })
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            let info = row.info.as_deref().map(decode).transpose()?;
            ensure!(
                entries
                    .insert(
                        path,
                        Record {
                            entry,
                            stamp,
                            attribute_stamp,
                            info
                        }
                    )
                    .is_none(),
                "duplicate Python index path"
            );
        }
        let config = store.folder_config(&self.id)?.unwrap_or_default();
        let select = |field: &str| -> Result<_> {
            let entries = config
                .get(field)
                .cloned()
                .unwrap_or_else(|| serde_json::json!([]));
            let entries: Vec<String> = serde_json::from_value(entries)?;
            entries
                .into_iter()
                .map(|path| {
                    let parts = path
                        .split('/')
                        .map(|part| part.as_bytes().to_vec())
                        .collect();
                    crate::crypto::read_path(&crate::crypto::path_value(&parts))
                })
                .collect()
        };
        // A verified predecessor may be kept while its newer version is
        // incomplete (including an imported transfer). It is not a local edit.
        let mut migration_baselines = std::collections::BTreeMap::new();
        for row in store.partials(&self.id)? {
            let Some(expected) = row.stamp.as_deref() else {
                continue;
            };
            let expected = StoredFingerprint::decode(expected)?;
            let entry = decode(&row.entry)?;
            key.verify_entry(public.as_ref(), &entry)?;
            let wire = entry_path(&entry, key)?;
            ensure!(wire.join(&b'/') == row.path, "v1 partial path mismatch");
            let logical = key.logical(entry.field("main")?)?;
            let path = crate::crypto::read_path(logical.field("path")?)?;
            if let Ok(file) = open_share_file(root, &path) {
                let observed = super::stamp(&file.metadata()?);
                if StoredFingerprint::decode(&encode_stamp(observed)?)? == expected {
                    migration_baselines.insert(wire, observed);
                }
            }
        }
        Ok(Index {
            public,
            entries,
            selected: select("selected")?,
            excluded: select("excluded")?,
            migration_baselines,
        })
    }

    pub(super) fn save(&self, key: &ShareKey, prior: &Index, index: &Index) -> Result<()> {
        let records = index
            .entries
            .iter()
            .filter(|(path, record)| prior.entries.get(*path) != Some(*record))
            .map(|(path, record)| -> Result<_> {
                let logical = key.logical(record.entry.field("main")?)?;
                let stamp = record
                    .stamp
                    .map(|s| -> Result<_> {
                        let kind = logical.num("type")?;
                        if kind == 2 || kind == 3 {
                            let third = if kind == 2 {
                                Value::Int(s.mode.into())
                            } else {
                                bytes(logical.data("link")?)
                            };
                            return Ok(encode(&Value::List(vec![
                                Value::Int(s.dev.try_into()?),
                                Value::Int(s.ino.try_into()?),
                                third,
                            ])));
                        }
                        encode_stamp(s)
                    })
                    .transpose()?;
                Ok(FileRow {
                    path: path.join(&b'/'),
                    entry: encode(&record.entry),
                    stamp: match record.attribute_stamp {
                        Some(observation) => Some(encode(&observation.value()?)),
                        None => stamp,
                    },
                    info: record.info.as_ref().map(encode),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut db = SqliteStore::open(&self.state)?;
        if let Some(public) = index.public {
            db.put_settings(&[(
                &format!("public:{}", self.id),
                hex::encode(public.as_bytes()),
            )])?;
        }
        let finished = db
            .partials(&self.id)?
            .into_iter()
            .filter_map(|partial| {
                let row = records.iter().find(|row| row.path == partial.path)?;
                let installed = decode(&row.entry).ok()?;
                let previous = decode(&partial.entry).ok()?;
                let state = installed.field("main").ok()?.num("state").ok()?;
                if installed.data("sig").ok()? == previous.data("sig").ok()? || state == 2 {
                    Some(partial.path)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let convert = |paths: &std::collections::BTreeSet<crate::crypto::RelativePath>| -> Result<Vec<String>> {
            paths.iter().map(|path| String::from_utf8(path.join(&b'/')).context("Python selection path is not UTF-8")).collect()
        };
        let selected = convert(&index.selected)?;
        let excluded = convert(&index.excluded)?;
        let selection = (prior.selected != index.selected || prior.excluded != index.excluded)
            .then_some((selected.as_slice(), excluded.as_slice()));
        db.put_index(
            &self.id,
            &records,
            &finished,
            index
                .public
                .as_ref()
                .map(|public| public.as_bytes().as_slice()),
            selection,
        )
    }
}
