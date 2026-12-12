// SPDX-License-Identifier: MPL-2.0

//! Storage boundary for the versioned, implementation-neutral SQLite volume.

use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

use super::{settings::Settings, KnownHost, PeerId, Registration, State};
use crate::crypto::{random, ShareKey};
use crate::folder::Preferences;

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

// Explicit field names of the v1 volume format. This mapping must not
// change automatically when the in-memory Preferences struct changes.
macro_rules! disk_preferences {
    ($visit:ident) => {
        $visit!(selective, "selective");
        $visit!(placeholders, "placeholders");
        $visit!(legacy_placeholders, "legacy_placeholders");
        $visit!(searchlan, "searchlan");
        $visit!(searchdht, "searchdht");
        $visit!(usetracker, "usetracker");
        $visit!(relay, "relay");
        $visit!(usehosts, "usehosts");
        $visit!(deletetotrash, "deletetotrash");
        $visit!(overwrite, "override");
        $visit!(paused, "paused");
        $visit!(transferpriority, "transferpriority");
    };
}

fn read_disk_preferences(data: &Value) -> Result<Preferences> {
    let mut prefs = Preferences::default();
    macro_rules! read {
        ($field:ident, $key:literal) => {
            if let Some(value) = data.get($key) {
                prefs.$field = serde_json::from_value(value.clone())
                    .with_context(|| concat!("invalid stored folder field: ", $key))?;
            }
        };
    }
    disk_preferences!(read);
    ensure!(
        prefs.transferpriority < 5,
        "invalid stored transfer priority"
    );
    Ok(prefs)
}

fn write_disk_preferences(data: &mut serde_json::Map<String, Value>, prefs: &Preferences) {
    macro_rules! write {
        ($field:ident, $key:literal) => {
            data.insert($key.to_owned(), json!(prefs.$field));
        };
    }
    disk_preferences!(write);
}

/// Disk contract v1 fingerprint, in the specified field order.
/// It is a local change detector, not a signed version or an archive mode.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StoredFingerprint {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i64,
    pub(crate) ctime_ns: i64,
}

impl StoredFingerprint {
    pub(crate) fn decode(data: &[u8]) -> Result<Self> {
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

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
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
pub(crate) struct FileRow {
    pub(crate) path: Vec<u8>,
    pub(crate) entry: Vec<u8>,
    pub(crate) stamp: Option<Vec<u8>>,
    pub(crate) info: Option<Vec<u8>>,
}

pub(crate) struct ArchiveRow {
    pub(crate) id: String,
    pub(crate) path: Vec<u8>,
    pub(crate) stored: Vec<u8>,
    pub(crate) hash: Vec<u8>,
    pub(crate) archived_at: i64,
    pub(crate) mode: u32,
    pub(crate) reason: String,
    pub(crate) stamp: Vec<u8>,
}

pub(crate) struct SqliteStore {
    db: Connection,
}

impl SqliteStore {
    pub(super) fn initialize(storage: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = storage.join("rustle-sync.sqlite3");
        if !path.exists() {
            let _file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            let db = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            db.execute_batch(include_str!("storage_schema.sql"))?;
        }
        Self::open(storage)
    }

    pub(super) fn load_preview(&self, defaults: Settings) -> Result<State> {
        for table in ["advanced_shares", "transfer_jobs"] {
            let query = format!("SELECT EXISTS(SELECT 1 FROM {table})");
            ensure!(
                !self.db.query_row(&query, [], |row| row.get::<_, bool>(0))?,
                "shared storage preview does not support {table}"
            );
        }
        let mut folders = std::collections::BTreeMap::new();
        for (local_id, data) in self.folders::<Value>()? {
            let key = ShareKey::parse(data["key"].as_str().context("missing stored share key")?)?;
            ensure!(
                matches!(key.kind, b'A' | b'B' | b'G' | b'H' | b'D' | b'E')
                    && data["service"] != true
                    && data["id"].as_str() == Some(&local_id)
                    && local_id.parse::<u64>().is_ok()
                    && local_id.as_bytes().iter().all(u8::is_ascii_digit),
                "unsupported stored share in shared storage preview"
            );
            let remote_id = hex::encode(&key.share);
            let prefs = read_disk_preferences(&data)?;
            let root = match data.get("path") {
                Some(Value::Null) => None,
                Some(Value::String(path)) => Some(path.as_str()),
                _ => anyhow::bail!("invalid stored folder path"),
            };
            let hosts = data.get("hosts").cloned().unwrap_or_else(|| json!([]));
            let hosts = serde_json::from_value::<Vec<String>>(hosts)?
                .iter()
                .map(|host| KnownHost::parse(host))
                .collect::<Result<_>>()?;
            let entry = Registration {
                path: root.unwrap_or_default().into(),
                index: hex::encode(random::<16>()),
                local_id: Some(local_id),
                secret: key.text,
                name: data["name"].as_str().unwrap_or_default().into(),
                hosts,
                disconnected: root.is_none(),
                job: None,
                master: false,
                prefs,
            };
            ensure!(
                folders.insert(remote_id, entry).is_none(),
                "duplicate stored share"
            );
        }
        let (paused, settings) = self.read_settings(defaults)?;
        Ok(State {
            peer: match self.peer_id()? {
                Some(id) => id,
                None => {
                    ensure!(
                        folders.is_empty(),
                        "missing peer ID in existing shared volume"
                    );
                    random()
                }
            },
            paused,
            folders,
            settings: Some(settings),
            jobs: Default::default(),
            master: None,
        })
    }

    pub(super) fn save_preview(&mut self, state: &State) -> Result<()> {
        ensure!(
            state.jobs.is_empty() && state.master.is_none(),
            "unsupported shared storage preview feature"
        );
        let tx = self.db.transaction()?;
        for entry in state.folders.values() {
            let id = entry
                .local_id
                .as_deref()
                .context("missing local registration ID")?;
            let existing: Option<String> = tx
                .query_row("SELECT config FROM folders WHERE id=?1", [id], |r| r.get(0))
                .optional()?;
            let mut data: serde_json::Map<String, Value> = existing
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?
                .unwrap_or_default();
            write_disk_preferences(&mut data, &entry.prefs);
            for (key, value) in [
                ("id", json!(id)),
                ("name", json!(entry.name)),
                ("key", json!(entry.secret)),
                (
                    "path",
                    if entry.disconnected {
                        Value::Null
                    } else {
                        json!(entry.path)
                    },
                ),
                (
                    "hosts",
                    json!(entry
                        .hosts
                        .iter()
                        .map(KnownHost::format)
                        .collect::<Vec<_>>()),
                ),
            ] {
                data.insert(key.to_owned(), value);
            }
            tx.execute(
                "INSERT INTO folders(id,config) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET config=excluded.config",
                params![id, serde_json::to_string(&data)?],
            )?;
        }
        Self::write_settings_to(
            &tx,
            state.peer,
            state.paused,
            state
                .settings
                .as_ref()
                .context("missing portable settings")?,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Called only under the daemon's existing exclusive volume lock.
    /// Never silently creates a second or empty volume at this path.
    pub(crate) fn open(storage: &Path) -> Result<Self> {
        let path = storage.join("rustle-sync.sqlite3");
        let metadata = fs::symlink_metadata(&path).context("opening shared state database")?;
        ensure!(
            metadata.is_file(),
            "shared state database is not a regular file"
        );
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        let id: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            id == 0x52534c53 && version == 1,
            "unsupported shared state format (application_id={id}, version={version})"
        );
        for query in [
            "SELECT name, value FROM settings LIMIT 0",
            "SELECT id, config FROM folders LIMIT 0",
            "SELECT folder, path, entry, stamp, info FROM files LIMIT 0",
        ] {
            db.prepare(query)
                .context("invalid shared state database schema")?;
        }
        Ok(Self { db })
    }

    pub(crate) fn setting<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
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
            .context("invalid JSON in shared state")
    }

    pub(crate) fn put_settings<T: Serialize>(&mut self, values: &[(&str, T)]) -> Result<()> {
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

    pub(crate) fn peer_id(&self) -> Result<Option<PeerId>> {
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

    fn write_settings_to(
        db: &Connection,
        peer: PeerId,
        paused: bool,
        data: &Settings,
    ) -> Result<()> {
        let rate = |n: u64| if n == 0 { -1 } else { n as i64 };
        let values = [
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
        ];
        for (name, value) in values {
            db.execute(
                "INSERT INTO settings(name,value) VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                params![name, serde_json::to_string(&value)?],
            )?;
        }
        Ok(())
    }

    pub(crate) fn folder_config(&self, id: &str) -> Result<Option<Value>> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT config FROM folders WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(raw.map(|raw| serde_json::from_str(&raw)).transpose()?)
    }

    pub(crate) fn folders<T: DeserializeOwned>(&self) -> Result<Vec<(String, T)>> {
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
    #[cfg(test)]
    pub(crate) fn update_folder(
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

    pub(crate) fn files(&self, folder: &str) -> Result<Vec<FileRow>> {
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

    pub(crate) fn archives(&self, folder: &str, root: &[u8]) -> Result<Vec<ArchiveRow>> {
        let mut stmt = self.db.prepare(
            "SELECT id,path,stored,hash,archived_at,mode,reason,stamp FROM archives WHERE folder=?1 AND root=?2 ORDER BY archived_at DESC,id DESC",
        )?;
        let rows = stmt.query_map(params![folder, root], |r| {
            Ok(ArchiveRow {
                id: r.get(0)?,
                path: r.get(1)?,
                stored: r.get(2)?,
                hash: r.get(3)?,
                archived_at: r.get(4)?,
                mode: r.get(5)?,
                reason: r.get(6)?,
                stamp: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn put_archive(&self, folder: &str, root: &[u8], row: &ArchiveRow) -> Result<()> {
        self.db.execute(
            "INSERT INTO archives(folder,root,id,path,stored,hash,archived_at,mode,reason,stamp) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![folder,root,row.id,row.path,row.stored,row.hash,row.archived_at,row.mode,row.reason,row.stamp],
        )?;
        Ok(())
    }

    pub(crate) fn delete_archive(&self, folder: &str, root: &[u8], id: &str) -> Result<()> {
        self.db.execute(
            "DELETE FROM archives WHERE folder=?1 AND root=?2 AND id=?3",
            params![folder, root, id],
        )?;
        Ok(())
    }

    pub(crate) fn partials(&self, folder: &str) -> Result<Vec<FileRow>> {
        let mut stmt = self.db.prepare(
            "SELECT path, entry, baseline, info FROM partial_files WHERE folder = ?1 ORDER BY path",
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

    pub(crate) fn put_partial(&self, folder: &str, row: &FileRow) -> Result<()> {
        self.db.execute(
            "INSERT INTO partial_files(folder,path,entry,info,baseline) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(folder,path) DO UPDATE SET entry=excluded.entry,info=excluded.info,baseline=excluded.baseline",
            params![folder,row.path,row.entry,row.info,row.stamp],
        )?;
        Ok(())
    }

    /// Preserve all rows not explicitly updated, including tombstones. Clear
    /// download bookkeeping in the same SQL transaction as the signed write.
    #[cfg(test)]
    pub(crate) fn put_files(
        &mut self,
        folder: &str,
        rows: &[FileRow],
        finished: &[Vec<u8>],
    ) -> Result<()> {
        self.put_index(folder, rows, finished, None, None)
    }

    pub(crate) fn put_index(
        &mut self,
        folder: &str,
        records: &[FileRow],
        finished: &[Vec<u8>],
        public: Option<&[u8]>,
        selection: Option<(&[String], &[String])>,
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
        if let Some(public) = public {
            tx.execute(
                "INSERT INTO settings(name,value) VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                params![format!("public:{folder}"), serde_json::to_string(&hex::encode(public))?],
            )?;
        }
        if let Some((included, excluded)) = selection {
            let raw: String =
                tx.query_row("SELECT config FROM folders WHERE id=?1", [folder], |row| {
                    row.get(0)
                })?;
            let mut config: serde_json::Map<String, Value> = serde_json::from_str(&raw)?;
            config.insert("selected".into(), json!(included));
            config.insert("excluded".into(), json!(excluded));
            tx.execute(
                "UPDATE folders SET config=?2 WHERE id=?1",
                params![folder, serde_json::to_string(&config)?],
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
        db.execute_batch(include_str!("storage_schema.sql"))?;
        db.execute_batch(
            "INSERT INTO settings VALUES ('peer_id', '\"112233\"'), ('dht_nodes', '[1,2]');
             INSERT INTO folders VALUES ('123', '{\"id\":\"123\",\"key\":\"existing\"}');
             INSERT INTO files VALUES ('123', x'ff', x'64313a7869326565', NULL, NULL);
             INSERT INTO partial_files(folder,path,entry,info) VALUES ('123', x'ff', x'00', x'00');",
        )?;
        drop(db);
        let mut store = SqliteStore::open(tmp.path())?;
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
        SqliteStore::write_settings_to(&store.db, [9; 20], paused, &data)?;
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
        let mut store = SqliteStore::open(Path::new(&folder))?;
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
        let row = StoredFingerprint {
            dev: 33,
            ino: 100,
            size: 42,
            mtime_ns: -1,
            ctime_ns: 1700000000123456789,
        };
        let bytes = b"li33ei100ei42ei-1ei1700000000123456789ee";
        assert_eq!(StoredFingerprint::decode(bytes)?, row);
        assert_eq!(row.encode()?, bytes);
        assert!(StoredFingerprint::decode(b"li33ei100ei42ei-1ee").is_err());
        Ok(())
    }

    #[test]
    fn unknown_schema_is_not_rewritten() -> Result<()> {
        for (id, version) in [(0, 0), (0x52534c53, 99)] {
            let tmp = tempfile::tempdir()?;
            let path = tmp.path().join("rustle-sync.sqlite3");
            let db = Connection::open(&path)?;
            db.pragma_update(None, "application_id", id)?;
            db.pragma_update(None, "user_version", version)?;
            db.execute_batch(
                "CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('unchanged');",
            )?;
            drop(db);
            let old = fs::read(&path)?;
            assert!(SqliteStore::initialize(tmp.path()).is_err());
            assert_eq!(fs::read(&path)?, old);
        }
        Ok(())
    }

    #[test]
    fn never_creates_a_database_or_opens_a_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("rustle-sync.sqlite3");
        assert!(SqliteStore::open(tmp.path()).is_err());
        assert!(!path.exists());
        std::os::unix::fs::symlink("missing", &path)?;
        assert!(SqliteStore::open(tmp.path()).is_err());
        Ok(())
    }
}
