// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use ed25519_dalek::VerifyingKey;

use crate::bencode::{bytes, decode, encode, Value};
use crate::crypto::{RelativePath, ShareKey};
use crate::daemon::sqlite_store::{read_folder_selection, FileRow, SqliteStore, StoredFingerprint};

use super::{
    entry_path, open_share_file, share_file_status, streams::AttributeStamp,
    verify_persisted_entry, Index, OpenDirectory, Record, RootIdentity, Stamp,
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
        let mut store = SqliteStore::open(&self.state)?;
        // Prepare a proven device-number mapping without writing until all
        // persisted entries and partial predecessor observations are read.
        let identity_config = store.folder_config(&self.id)?;
        let renumbered = if identity_config
            .as_ref()
            .and_then(|value| value.get("paused"))
            .and_then(serde_json::Value::as_bool)
            != Some(true)
            && identity_config
                .as_ref()
                .and_then(|value| value.get("path"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| Path::new(path) == root)
        {
            match (
                RootIdentity::from_config(identity_config.as_ref()),
                OpenDirectory::root(root).and_then(|directory| directory.root_identity()),
            ) {
                (Ok(Some(previous)), Ok(current)) => previous
                    .renumbering(current)
                    .map(|devices| (devices, current)),
                _ => None,
            }
        } else {
            None
        };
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
            if !verify_persisted_entry(key, public.as_ref(), &entry)? {
                continue;
            }
            let path = entry_path(&entry, key)?;
            ensure!(
                path.join(&b'/') == row.path,
                "Python file index path mismatch"
            );
            let logical = key.logical(entry.field("main")?)?;
            let kind = logical.num("type")?;
            let ciphertext_stream = kind == 5 && key.kind == b'F';
            let disk_path = if ciphertext_stream {
                crate::crypto::ciphertext_stream_path(&path)
            } else {
                crate::crypto::read_path(logical.field("path")?)?
            };
            let stamp = row
                .stamp
                .as_deref()
                .filter(|_| kind != 5 || ciphertext_stream)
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
                        .map_or(0, |meta| meta.mode());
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
            let attribute_stamp = if kind == 5 && !ciphertext_stream {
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
        // A verified predecessor may be kept while its newer version is
        // incomplete (including an imported transfer). It is not a local edit.
        let mut migration_baselines = std::collections::BTreeMap::new();
        let mut rebased_baselines = std::collections::BTreeMap::new();
        for row in store.partials(&self.id)? {
            let Some(expected) = row.stamp.as_deref() else {
                continue;
            };
            let entry = decode(&row.entry)?;
            if !verify_persisted_entry(key, public.as_ref(), &entry)? {
                continue;
            }
            let mut expected = StoredFingerprint::decode(expected)?;
            let wire = entry_path(&entry, key)?;
            ensure!(wire.join(&b'/') == row.path, "v1 partial path mismatch");
            let logical = key.logical(entry.field("main")?)?;
            let path = crate::crypto::read_path(logical.field("path")?)?;
            if let Ok(file) = open_share_file(root, &path) {
                let observed = super::stamp(&file.metadata()?);
                let actual = StoredFingerprint::decode(&encode_stamp(observed)?)?;
                if actual == expected {
                    migration_baselines.insert(wire, observed);
                } else if let Some(((old, new), _)) = renumbered {
                    if expected.dev == old {
                        expected.dev = new;
                        if actual == expected {
                            rebased_baselines.insert(wire, observed);
                        }
                    }
                }
            }
        }
        let mut index = Index {
            generation: 0,
            public,
            entries,
            selected: read_folder_selection(&config, "selected")?,
            excluded: read_folder_selection(&config, "excluded")?,
            migration_baselines,
        };
        if let Some(((old, new), current)) = renumbered {
            if OpenDirectory::root(root)
                .and_then(|directory| directory.root_identity())
                .is_ok_and(|observed| observed == current)
            {
                match store.bind_root_identity(&self.id, current) {
                    Ok(()) => {
                        index.rebase_device(old, new);
                        index.migration_baselines.extend(rebased_baselines);
                    }
                    Err(error) => {
                        log::warn!(
                            "Could not rebase root identity during startup for {}: {error}",
                            self.id
                        );
                    }
                }
            }
        }
        Ok(index)
    }

    pub(super) fn save(&self, key: &ShareKey, prior: &Index, index: &Index) -> Result<()> {
        let changed: Vec<_> = index
            .entries
            .iter()
            .filter(|(path, record)| prior.entries.get(*path) != Some(*record))
            .collect();
        let selection = (prior.selected != index.selected || prior.excluded != index.excluded)
            .then_some((&index.selected, &index.excluded));
        self.save_delta(key, &changed, index.public, selection)
    }

    pub(super) fn save_delta(
        &self,
        key: &ShareKey,
        changed: &[(&RelativePath, &Record)],
        public: Option<VerifyingKey>,
        selection: Option<(&BTreeSet<RelativePath>, &BTreeSet<RelativePath>)>,
    ) -> Result<()> {
        let records = changed
            .iter()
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
        if selection.is_none() {
            return db.put_index_records(
                &self.id,
                &records,
                public.as_ref().map(|key| key.as_bytes().as_slice()),
                |row, previous| {
                    let Ok(installed) = decode(&row.entry) else {
                        return false;
                    };
                    let Ok(previous) = decode(previous) else {
                        return false;
                    };
                    let Ok(state) = installed.field("main").and_then(|main| main.num("state"))
                    else {
                        return false;
                    };
                    state == 2
                        || installed
                            .data("sig")
                            .ok()
                            .zip(previous.data("sig").ok())
                            .is_some_and(|(installed, previous)| installed == previous)
                },
            );
        }
        let finished = if records.is_empty() {
            Vec::new()
        } else {
            let partials = db.partials(&self.id)?;
            if partials.is_empty() {
                Vec::new()
            } else {
                let by_path: HashMap<&[u8], &FileRow> = records
                    .iter()
                    .map(|row| (row.path.as_slice(), row))
                    .collect();
                partials
                    .into_iter()
                    .filter_map(|partial| {
                        let row = by_path.get(partial.path.as_slice())?;
                        let installed = decode(&row.entry).ok()?;
                        let previous = decode(&partial.entry).ok()?;
                        let state = installed.field("main").ok()?.num("state").ok()?;
                        if installed.data("sig").ok()? == previous.data("sig").ok()? || state == 2 {
                            Some(partial.path)
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
            }
        };
        let convert = |paths: &BTreeSet<RelativePath>| -> Vec<String> {
            paths
                .iter()
                .map(|path| hex::encode(path.join(&b'/')))
                .collect()
        };
        let converted =
            selection.map(|(selected, excluded)| (convert(selected), convert(excluded)));
        let selection_slices = converted
            .as_ref()
            .map(|(selected, excluded)| (selected.as_slice(), excluded.as_slice()));
        db.put_index(
            &self.id,
            &records,
            &finished,
            public.as_ref().map(|public| public.as_bytes().as_slice()),
            selection_slices,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advanced::{AclStorage, Advanced, Identity};
    use crate::bencode::{dict, int, Dict};
    use crate::crypto::path_value;
    use crate::folder::{now, stamp};
    use rusqlite::{params, Connection};
    use std::{fs, sync::Arc};

    #[test]
    fn reload_ignores_advanced_records_no_longer_authorized_by_acl() -> Result<()> {
        let state = tempfile::tempdir()?;
        let db = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("../daemon/storage_schema.sql"))?;
        let id = "fixture-share";
        db.execute("INSERT INTO folders VALUES (?1, '{}')", [id])?;
        let local_peer = [1; 20];
        let writer_peer = [2; 20];
        let owner = Arc::new(Identity::create(b"Fixture owner")?);
        let writer = Arc::new(Identity::create(b"Fixture writer")?);
        let writer_id = writer.user;
        let enrollment = owner.enroll_owner(local_peer)?;
        let owner_record = dict([
            ("protocol", bytes("advanced")),
            ("version", int(1)),
            (
                "members",
                Value::Dict(Dict::from([(writer_id.to_vec(), writer.public())])),
            ),
        ]);
        db.execute(
            "INSERT INTO advanced_shares VALUES (?1,?2)",
            params![id, encode(&owner_record)],
        )?;
        drop(db);
        let acl_storage = || AclStorage {
            volume: state.path().to_owned(),
            folder: id.to_owned(),
        };
        let owner = Arc::new(Advanced::load(
            owner,
            &enrollment,
            None,
            acl_storage(),
            None,
        )?);
        let access = owner
            .update_member(
                local_peer,
                writer_id,
                "write",
                Some(&writer.public()),
                vec![],
            )?
            .context("owner did not issue a writer certificate")?;
        let writer_enrollment = dict([
            ("root_cert", enrollment.field("root_cert")?.clone()),
            ("access_cert", bytes(access)),
            ("acl", Value::List(owner.records())),
        ]);
        let writer = ShareKey::advanced(Arc::new(Advanced::load(
            writer,
            &writer_enrollment,
            None,
            acl_storage(),
            None,
        )?));
        let key = ShareKey::advanced(Arc::clone(&owner));
        let row = |key: &ShareKey, peer: &[u8], name: &[u8]| -> Result<FileRow> {
            Ok(FileRow {
                path: name.to_vec(),
                entry: encode(&key.sign(dict([
                    ("owner", bytes(peer)),
                    ("path", path_value(&vec![name.to_vec()])),
                    ("state", int(1)),
                    ("time", Value::Int(now())),
                    ("type", int(1)),
                    ("size", int(0)),
                ]))?),
                stamp: None,
                info: None,
            })
        };
        let owner_file = row(&key, &local_peer, b"owner-file")?;
        let writer_file = row(&writer, &writer_peer, b"writer-file")?;
        let mut writer_partial = row(&writer, &writer_peer, b"writer-partial")?;
        let share = tempfile::tempdir()?;
        let destination = share.path().join("writer-partial");
        fs::write(&destination, b"local predecessor fixture")?;
        writer_partial.stamp = Some(encode_stamp(stamp(&fs::metadata(&destination)?))?);
        writer_partial.info = Some(encode(&Value::Dict(Dict::new())));
        let mut db = SqliteStore::open(state.path())?;
        db.put_files(id, &[owner_file, writer_file], &[])?;
        db.put_partial(id, &writer_partial)?;
        let stored = StoredIndex {
            state: state.path().to_owned(),
            id: id.to_owned(),
        };
        let before = stored.load(share.path(), &key)?;
        assert_eq!(before.entries.len(), 2);
        assert_eq!(before.migration_baselines.len(), 1);

        owner.update_member(local_peer, writer_id, "revoked", None, vec![])?;
        let connection = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        let raw: Vec<u8> = connection.query_row(
            "SELECT data FROM advanced_shares WHERE folder=?1",
            [id],
            |row| row.get(0),
        )?;
        let saved = decode(&raw)?;
        let acl = saved.field("acl")?;
        let mut reopened_enrollment = enrollment.clone();
        reopened_enrollment.put("acl", acl.field("entries")?.clone());
        let reopened = ShareKey::advanced(Arc::new(Advanced::load(
            Arc::clone(&owner.identity),
            &reopened_enrollment,
            None,
            acl_storage(),
            Some((acl.data("hash")?, false)),
        )?));
        let after = stored.load(share.path(), &reopened)?;
        assert_eq!(after.entries.len(), 1);
        assert!(after.entries.contains_key(&vec![b"owner-file".to_vec()]));
        assert!(after.migration_baselines.is_empty());
        assert_eq!(
            db.files(id)?.len(),
            2,
            "reload must not rewrite stored history"
        );
        assert_eq!(db.partials(id)?.len(), 1);
        Ok(())
    }

    #[test]
    fn stored_index_delta_persists_batch_and_reloads() -> Result<()> {
        let state = tempfile::tempdir()?;
        let share = tempfile::tempdir()?;
        let db = Connection::open(state.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("../daemon/storage_schema.sql"))?;
        let id = "delta-share";
        db.execute("INSERT INTO folders VALUES (?1, '{}')", [id])?;
        let rw = ShareKey::generate(Some(2), None)?;
        let ro_secret = rw.read_key();
        let stored = StoredIndex {
            state: state.path().to_owned(),
            id: id.to_owned(),
        };
        let prefs = crate::folder::Preferences {
            selective: true,
            placeholders: true,
            ..Default::default()
        };
        let folder = crate::folder::Folder::new_stored(
            share.path().to_owned(),
            ShareKey::parse(&ro_secret)?,
            [4; 20],
            false,
            prefs.clone(),
            stored.clone(),
        )?;
        folder.remember_public(rw.signer.as_ref().unwrap().verifying_key().as_bytes())?;
        let make_entry = |name: &[u8]| -> Result<Value> {
            let mut entry = rw.sign(dict([
                ("owner", bytes([1; 20])),
                ("path", path_value(&vec![name.to_vec()])),
                ("time", int(10)),
                ("otime", int(1)),
                ("type", int(1)),
                ("state", int(1)),
                ("size", int(12)),
                ("npieces", int(1)),
                ("hash", bytes(vec![0; rw.digest_size()])),
                ("perm", int(0o644)),
            ]))?;
            entry.put("have", int(1));
            Ok(entry)
        };
        let first = make_entry(b"first.bin")?;
        let second = make_entry(b"second.bin")?;
        let handled = folder.index_unselected_batch(&[&first, &second], true)?;
        assert_eq!(handled, vec![true, true]);
        assert!(share.path().join("first.bin.rsls").exists());
        assert!(share.path().join("second.bin.rsls").exists());

        // Reloading from SQLite must see both delta-persisted rows and recreate
        // a manually removed placeholder on the initial scan after restart.
        fs::remove_file(share.path().join("first.bin.rsls"))?;
        let reloaded = crate::folder::Folder::new_stored(
            share.path().to_owned(),
            ShareKey::parse(&ro_secret)?,
            [4; 20],
            false,
            prefs,
            stored,
        )?;
        assert_eq!(reloaded.tree()?.entries.len(), 2);
        reloaded.scan()?;
        assert!(share.path().join("first.bin.rsls").exists());
        Ok(())
    }
}
