// SPDX-License-Identifier: MPL-2.0

//! Storage boundary for the existing Python daemon database.

use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

use super::{settings::Settings, PeerId};

fn parse_rate(value: &Value) -> Result<u64> {
    let n = value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .context("invalid Python bandwidth limit")?;
    ensure!(
        (-1..=i32::MAX as i64).contains(&n),
        "invalid Python bandwidth limit"
    );
    Ok(n.max(0) as u64)
}

/// Python's filedata.file_fingerprint layout, in this exact field order.
/// It is a local change detector, not a signed version or an archive mode.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PythonFingerprint {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) mtime_ns: i64,
    pub(super) ctime_ns: i64,
}

impl PythonFingerprint {
    pub(super) fn decode(data: &[u8]) -> Result<Self> {
        let value = crate::bencode::decode(data)?;
        let values = value.list()?;
        ensure!(values.len() == 5, "invalid Python file fingerprint");
        Ok(Self {
            dev: values[0].int()?.try_into()?,
            ino: values[1].int()?.try_into()?,
            size: values[2].int()?.try_into()?,
            mtime_ns: values[3].int()?,
            ctime_ns: values[4].int()?,
        })
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        use crate::bencode::{encode, Value};
        Ok(encode(&Value::List(
            [
                self.dev.try_into()?,
                self.ino.try_into()?,
                self.size.try_into()?,
                self.mtime_ns,
                self.ctime_ns,
            ]
            .map(Value::Int)
            .to_vec(),
        )))
    }
}

/// Signed records are opaque here. The sync engine owns signature validation.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FileRow {
    pub(super) path: Vec<u8>,
    pub(super) entry: Vec<u8>,
    pub(super) stamp: Option<Vec<u8>>,
    pub(super) info: Option<Vec<u8>>,
}

pub(super) struct PythonStore {
    db: Connection,
}

impl PythonStore {
    /// Called only under the daemon's existing exclusive volume lock.
    /// Never silently creates a second or empty volume at this path.
    pub(super) fn open(storage: &Path) -> Result<Self> {
        let path = storage.join("rustle-sync.sqlite3");
        let metadata = fs::symlink_metadata(&path).context("opening Python state database")?;
        ensure!(
            metadata.is_file(),
            "Python state database is not a regular file"
        );
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        // Reading an unknown schema as an empty node is unsafe.
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            version == 0,
            "unsupported Python state schema version {version}"
        );
        for query in [
            "SELECT name, value FROM settings LIMIT 0",
            "SELECT id, config FROM folders LIMIT 0",
            "SELECT folder, path, entry, stamp, info FROM files LIMIT 0",
        ] {
            db.prepare(query)
                .context("invalid Python state database schema")?;
        }
        Ok(Self { db })
    }

    pub(super) fn setting<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let value: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|raw| serde_json::from_str(&raw))
            .transpose()
            .context("invalid JSON in Python state")
    }

    pub(super) fn put_settings<T: Serialize>(&mut self, values: &[(&str, T)]) -> Result<()> {
        let tx = self.db.transaction()?;
        for (name, value) in values {
            tx.execute(
                "INSERT INTO settings (name, value) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                params![name, serde_json::to_string(value)?],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn peer_id(&self) -> Result<Option<PeerId>> {
        self.setting::<String>("peer_id")?
            .map(|text| {
                hex::decode(text)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid persisted Python peer ID"))
            })
            .transpose()
    }

    pub(super) fn read_settings(&self, mut defaults: Settings) -> Result<(bool, Settings)> {
        let paused = self.setting("paused")?.unwrap_or(false);
        defaults.name = self.setting("device_name")?.unwrap_or(defaults.name);
        defaults.directory = self
            .setting("folders_storage_path")?
            .unwrap_or(defaults.directory);
        defaults.file_directory = self
            .setting("files_default_path")?
            .unwrap_or(defaults.file_directory);
        defaults.show_file_directory = self
            .setting("files_default_show_always")?
            .unwrap_or(defaults.show_file_directory);
        defaults.default_sync = self
            .setting("default_sync_level")?
            .unwrap_or(defaults.default_sync);
        defaults.job_ttl = self.setting("share_file_ttl")?.unwrap_or(defaults.job_ttl);
        if let Some(value) = self.setting::<Value>("sync_trash_ttl")? {
            let days = value
                .as_u64()
                .or_else(|| value.as_str()?.parse().ok())
                .context("invalid Python archive retention")?;
            ensure!(days <= i32::MAX as u64, "invalid Python archive retention");
            defaults.archive_days = days;
        }
        defaults.schedule = self
            .setting("weekly_schedule")?
            .unwrap_or(defaults.schedule);
        defaults.schedule.validate()?;
        if let Some(rates) = self.setting::<serde_json::Map<String, Value>>("transfer_rates")? {
            if let Some(down) = rates.get("dlrate") {
                defaults.download = parse_rate(down)?;
            }
            if let Some(up) = rates.get("ulrate") {
                defaults.upload = parse_rate(up)?;
            }
        }
        Ok((paused, defaults))
    }

    pub(super) fn write_settings(
        &mut self,
        peer: PeerId,
        paused: bool,
        data: &Settings,
    ) -> Result<()> {
        let rate = |n: u64| if n == 0 { -1 } else { n as i64 };
        self.put_settings(&[
            ("peer_id", json!(hex::encode(peer))),
            ("paused", json!(paused)),
            ("device_name", json!(data.name)),
            ("folders_storage_path", json!(data.directory)),
            ("files_default_path", json!(data.file_directory)),
            ("files_default_show_always", json!(data.show_file_directory)),
            ("default_sync_level", json!(data.default_sync)),
            ("share_file_ttl", json!(data.job_ttl)),
            ("sync_trash_ttl", json!(data.archive_days)),
            ("weekly_schedule", serde_json::to_value(&data.schedule)?),
            (
                "transfer_rates",
                json!({"dlrate": rate(data.download), "ulrate": rate(data.upload)}),
            ),
        ])
    }

    pub(super) fn folders<T: DeserializeOwned>(&self) -> Result<Vec<(String, T)>> {
        let mut stmt = self
            .db
            .prepare("SELECT id, config FROM folders ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut configs = Vec::new();
        while let Some(row) = rows.next()? {
            configs.push((
                row.get(0)?,
                serde_json::from_str(&row.get::<_, String>(1)?)?,
            ));
        }
        Ok(configs)
    }

    /// Patch a folder's existing JSON instead of replacing it with a Rust struct.
    /// Keep keys such as service flags and selections that the caller didn't touch.
    pub(super) fn update_folder(
        &mut self,
        id: &str,
        patch: &serde_json::Map<String, Value>,
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        let previous: String =
            tx.query_row("SELECT config FROM folders WHERE id = ?1", [id], |row| {
                row.get(0)
            })?;
        let mut config: serde_json::Map<String, Value> = serde_json::from_str(&previous)?;
        ensure!(
            config.get("id").and_then(Value::as_str) == Some(id),
            "Python folder ID mismatch"
        );
        ensure!(
            !patch.contains_key("id"),
            "cannot change a persisted folder ID"
        );
        config.extend(patch.clone());
        tx.execute(
            "UPDATE folders SET config = ?2 WHERE id = ?1",
            params![id, serde_json::to_string(&config)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn files(&self, folder: &str) -> Result<Vec<FileRow>> {
        let mut stmt = self.db.prepare(
            "SELECT path, entry, stamp, info FROM files WHERE folder = ?1 ORDER BY path",
        )?;
        let rows = stmt.query_map([folder], |row| {
            Ok(FileRow {
                path: row.get(0)?,
                entry: row.get(1)?,
                stamp: row.get(2)?,
                info: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Preserve all rows not explicitly updated, including tombstones. Clear
    /// download bookkeeping in the same SQL transaction as the signed write.
    pub(super) fn put_files(
        &mut self,
        folder: &str,
        records: &[FileRow],
        finished: &[Vec<u8>],
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        for row in records {
            tx.execute(
                "INSERT INTO files (folder, path, entry, stamp, info) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(folder, path) DO UPDATE SET entry = excluded.entry,
                    stamp = excluded.stamp, info = excluded.info",
                params![folder, row.path, row.entry, row.stamp, row.info],
            )?;
        }
        for path in finished {
            tx.execute(
                "DELETE FROM partial_files WHERE folder = ?1 AND path = ?2",
                params![folder, path],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_update_python_tables_without_replacing_unrelated_state() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("rustle-sync.sqlite3");
        let db = Connection::open(&path)?;
        db.execute_batch(
            "CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE folders(id TEXT PRIMARY KEY, config TEXT NOT NULL);
             CREATE TABLE files(folder TEXT REFERENCES folders(id), path BLOB, entry BLOB NOT NULL,
                                stamp BLOB, info BLOB, PRIMARY KEY(folder,path));
             CREATE TABLE partial_files(folder TEXT, path BLOB, PRIMARY KEY(folder,path));
             INSERT INTO settings VALUES ('peer_id', '\"112233\"'), ('dht_nodes', '[1,2]');
             INSERT INTO folders VALUES ('123', '{\"id\":\"123\",\"key\":\"existing\"}');
             INSERT INTO files VALUES ('123', x'ff', x'64313a7869326565', NULL, NULL);
             INSERT INTO partial_files VALUES ('123', x'ff');",
        )?;
        drop(db);
        let mut store = PythonStore::open(tmp.path())?;
        assert_eq!(
            store.setting::<String>("peer_id")?.as_deref(),
            Some("112233")
        );
        assert_eq!(store.folders::<Value>()?[0].0, "123");
        assert_eq!(store.files("123")?[0].path, [255]);
        store.update_folder("123", json!({"name":"updated"}).as_object().unwrap())?;
        assert_eq!(store.folders::<Value>()?[0].1["key"], json!("existing"));
        assert_eq!(store.folders::<Value>()?[0].1["name"], json!("updated"));
        assert!(store
            .update_folder("123", json!({"id":"321"}).as_object().unwrap())
            .is_err());
        store.put_settings(&[("paused", json!(true))])?;
        assert_eq!(store.setting::<Value>("dht_nodes")?, Some(json!([1, 2])));
        assert_eq!(store.setting::<bool>("paused")?, Some(true));
        assert!(store.peer_id().is_err());
        let defaults = Settings::startup(&serde_json::from_value(json!({}))?)?;
        store.put_settings(&[
            ("transfer_rates", json!({"dlrate": "200", "ulrate": -1})),
            ("sync_trash_ttl", json!("15")),
            ("device_name", json!("handoff")),
        ])?;
        let (paused, data) = store.read_settings(defaults)?;
        assert!(paused);
        assert_eq!(
            (data.download, data.upload, data.archive_days),
            (200, 0, 15)
        );
        assert_eq!(data.name, "handoff");
        store.write_settings([9; 20], paused, &data)?;
        assert_eq!(store.peer_id()?, Some([9; 20]));
        assert_eq!(
            store.setting::<Value>("transfer_rates")?,
            Some(json!({"dlrate": 200, "ulrate": -1}))
        );

        let row = FileRow {
            path: vec![255],
            entry: b"d1:xi3ee".to_vec(),
            stamp: None,
            info: None,
        };
        store.put_files("123", std::slice::from_ref(&row), &[row.path.clone()])?;
        assert_eq!(store.files("123")?, [row]);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM partial_files", [], |r| r
                    .get::<_, u32>(0))?,
            0
        );
        assert!(store.put_files("wrong", &store.files("123")?, &[]).is_err());
        Ok(())
    }

    #[test]
    fn python_process_fixture() -> Result<()> {
        let Some(folder) = std::env::var_os("RUSTLE_SYNC_PYTHON_STATE_FIXTURE") else {
            return Ok(());
        };
        let mut store = PythonStore::open(Path::new(&folder))?;
        assert_eq!(store.peer_id()?, Some([0x31; 20]));
        assert_eq!(store.folders::<Value>()?[0].0, "87");
        let rows = store.files("87")?;
        assert_eq!(rows[0].path, [255]);
        store.put_settings(&[("paused", json!(true))])?;
        store.update_folder("87", json!({"name":"updated by Rust"}).as_object().unwrap())?;
        store.put_files("87", &rows, &[vec![255]])?;
        Ok(())
    }

    #[test]
    fn python_fingerprints_use_full_epoch_nanoseconds() -> Result<()> {
        let row = PythonFingerprint {
            dev: 33,
            ino: 100,
            size: 42,
            mtime_ns: -1,
            ctime_ns: 1700000000123456789,
        };
        let bytes = b"li33ei100ei42ei-1ei1700000000123456789ee";
        assert_eq!(PythonFingerprint::decode(bytes)?, row);
        assert_eq!(row.encode()?, bytes);
        assert!(PythonFingerprint::decode(b"li33ei100ei42ei-1ee").is_err());
        Ok(())
    }

    #[test]
    fn never_creates_a_database_or_opens_a_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("rustle-sync.sqlite3");
        assert!(PythonStore::open(tmp.path()).is_err());
        assert!(!path.exists());
        std::os::unix::fs::symlink("missing", &path)?;
        assert!(PythonStore::open(tmp.path()).is_err());
        Ok(())
    }
}
