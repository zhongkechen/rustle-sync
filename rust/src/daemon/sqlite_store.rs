// SPDX-License-Identifier: MPL-2.0

//! Storage boundary for the versioned, implementation-neutral SQLite volume.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

use super::{jobs::Job, settings::Settings, KnownHost, PeerId, Registration, State};
use crate::bencode::{bytes, decode, dict, encode, int, Value as BValue};
use crate::crypto::{generate_peer_id, RelativePath, ShareKey};
use crate::folder::{Preferences, RootIdentity, RootUnavailable};

// A local registration ID is also a directory component in the piece cache.
pub(super) const SCHEMA: &str = include_str!("storage_schema.sql");

pub(crate) const APPLICATION_ID: i64 = 0x52534c53;
pub(crate) const SCHEMA_VERSION: i64 = 1;

pub(super) const MASTER_ID: &str = "__master__";

pub(super) fn valid_folder_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
}

// v1 uses hexadecimal relative local bytes in selected/excluded. The
// existing required format field is absent in early plaintext developer
// volumes. Only that absence enables migration of ordinary UTF-8 strings.
fn folder_format(key: &str) -> Result<&str> {
    if key.is_empty() {
        return Ok("advanced");
    }
    let kind = key.get(..1).context("invalid stored share key family")?;
    ensure!(
        matches!(kind, "A" | "B" | "D" | "E" | "F" | "G" | "H" | "M"),
        "invalid stored share key family"
    );
    Ok(kind)
}

pub(crate) fn read_folder_selection(
    data: &Value,
    field: &str,
) -> Result<std::collections::BTreeSet<RelativePath>> {
    let encoded = if let Some(format) = data.get("format") {
        let key = data["key"].as_str().context("missing stored share key")?;
        ensure!(
            format.as_str() == Some(folder_format(key)?),
            "stored format differs from share key"
        );
        true
    } else {
        false
    };
    let entries = data.get(field).cloned().unwrap_or_else(|| json!([]));
    let entries: Vec<String> = serde_json::from_value(entries)?;
    entries
        .into_iter()
        .map(|path| {
            let raw = if encoded {
                let raw = hex::decode(&path)?;
                ensure!(
                    hex::encode(&raw) == path,
                    "invalid hexadecimal selection path"
                );
                raw
            } else {
                path.into_bytes()
            };
            let parts: RelativePath = raw
                .split(|byte| *byte == b'/')
                .map(|part| part.to_vec())
                .collect();
            ensure!(
                (1..=32).contains(&parts.len())
                    && parts.iter().all(|part| crate::folder::visible_name(part)),
                "invalid stored selection path"
            );
            Ok(parts)
        })
        .collect()
}

fn upgrade_selection_encoding(data: &mut serde_json::Map<String, Value>) -> Result<()> {
    let old = Value::Object(data.clone());
    let fmt = folder_format(old["key"].as_str().context("missing stored share key")?)?;
    for field in ["selected", "excluded"] {
        let paths = read_folder_selection(&old, field)?;
        data.insert(
            field.into(),
            json!(paths
                .iter()
                .map(|path| hex::encode(path.join(&b'/')))
                .collect::<Vec<_>>()),
        );
    }
    data.insert("format".into(), json!(fmt));
    Ok(())
}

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

pub(super) fn read_disk_preferences(data: &Value) -> Result<Preferences> {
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

/// Reinterpret only the device number of a previously observed fingerprint
/// on the proven root volume. Preserve every other observation field; scan
/// comparisons still determine whether the actual child has changed.
fn rebase_fingerprint(raw: &[u8], partial: bool, old: u64, new: u64) -> Result<Option<Vec<u8>>> {
    let BValue::List(mut fields) = decode(raw)? else {
        anyhow::bail!("invalid local fingerprint");
    };
    let number = |value: &BValue| -> Result<u64> { Ok(value.int()?.try_into()?) };
    let position = match fields.as_slice() {
        [dev, ino, size, mtime, ctime] => {
            for value in [dev, ino, size] {
                number(value)?;
            }
            mtime.int()?;
            ctime.int()?;
            0
        }
        [dev, ino, mode_or_link] if !partial => {
            number(dev)?;
            number(ino)?;
            match mode_or_link {
                BValue::Int(mode) => {
                    u32::try_from(*mode)?;
                }
                BValue::Bytes(_) => (),
                _ => anyhow::bail!("invalid directory or symlink fingerprint"),
            }
            0
        }
        [tag, dev, ino, digest] if !partial && tag.bytes()? == b"xattr" => {
            number(dev)?;
            number(ino)?;
            ensure!(digest.bytes()?.len() == 20, "invalid attribute fingerprint");
            1
        }
        _ => anyhow::bail!("invalid local fingerprint"),
    };
    if number(&fields[position])? != old {
        return Ok(None);
    }
    fields[position] = BValue::Int(new.try_into()?);
    Ok(Some(encode(&BValue::List(fields))))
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

pub(crate) fn decode_legacy_advanced_record(raw: &[u8]) -> Result<BValue> {
    let record = decode(raw)?;
    check_advanced_tags(&record)?;
    Ok(record)
}

fn check_advanced_tags(record: &BValue) -> Result<()> {
    record
        .map()
        .context("Invalid stored advanced share record")?;
    ensure!(
        record.data("protocol").ok() == Some(b"advanced".as_slice())
            && record.num("version").ok() == Some(1),
        "Unsupported stored advanced share protocol or version"
    );
    Ok(())
}

pub(crate) fn validate_advanced_rows(db: &Connection, storage: &Path) -> Result<()> {
    use crate::advanced::{AclStorage, Advanced, Identity};
    let mut shares = std::collections::BTreeSet::new();
    let mut query = db.prepare("SELECT data, folder FROM advanced_shares")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let record = decode_legacy_advanced_record(&row.get::<_, Vec<u8>>(0)?)?;
        for field in [
            "descriptor",
            "share_id",
            "keypairs",
            "device_credential",
            "acl_tip",
            "cutoffs",
            "reservations",
        ] {
            ensure!(
                record.get(field).is_none(),
                "mixed advanced share protocols"
            );
        }
        let owner = record.num("owner")?;
        ensure!(matches!(owner, 0 | 1), "invalid advanced owner");
        for field in ["revoked", "denied"] {
            ensure!(
                matches!(record.number_or(field, 0)?, 0 | 1),
                "invalid advanced flag"
            );
        }
        let keys = record.field("identity")?;
        std::str::from_utf8(keys.data("name")?)?;
        let identity = std::sync::Arc::new(Identity::load_pkcs8(keys)?);
        let denied = record.number_or("denied", 0)? == 1;
        if record.get("root").is_none() {
            ensure!(
                owner == 0
                    && record.get("access").is_none()
                    && record.get("acl").is_none()
                    && record.data("share")?.len() == 32
                    && record.number_or("revoked", 0)? == 0
                    && record.data("invite")?.len() == if denied { 0 } else { 20 },
                "invalid pending or denied advanced enrollment"
            );
            ensure!(
                shares.insert(record.data("share")?.to_vec()),
                "duplicate advanced registration"
            );
            continue;
        }
        ensure!(
            !denied && (record.get("invite").is_none() || record.data("invite")?.is_empty()),
            "enrolled share has an outstanding invitation or denial"
        );
        let acl = record.field("acl")?;
        let enrollment = dict([
            ("root_cert", record.field("root")?.clone()),
            ("access_cert", record.field("access")?.clone()),
            ("acl", acl.field("entries")?.clone()),
        ]);
        let pinned = record
            .get("share")
            .map(|v| Ok::<[u8; 32], anyhow::Error>(v.bytes()?.try_into()?))
            .transpose()?;
        let advanced = Advanced::load(
            identity.clone(),
            &enrollment,
            pinned,
            AclStorage {
                volume: storage.to_owned(),
                folder: row.get(1)?,
            },
            Some((acl.data("hash")?, record.number_or("revoked", 0)? == 1)),
        )?;
        ensure!(
            shares.insert(advanced.share.to_vec()),
            "duplicate advanced registration"
        );
        ensure!(
            (advanced.owner == identity.user) == (owner == 1),
            "stored owner differs from authority"
        );
    }
    Ok(())
}

// Match records by their path within their parent, never by array position.
// Keep unknown values opaque, including nested values written by newer clients.
fn merge_job_items(old: &Value, current: &mut Value, id: &str) -> Result<()> {
    let mut prior = std::collections::BTreeMap::new();
    for item in old.as_array().into_iter().flatten() {
        let path = item[id].as_str().context("missing persisted job path")?;
        ensure!(
            prior.insert(path, item).is_none(),
            "ambiguous persisted job path"
        );
    }
    for item in current.as_array_mut().context("expected transfer array")? {
        let path = item[id].as_str().context("missing job path")?;
        let Some(saved) = prior.remove(path) else {
            continue;
        };
        if id == "src_path" {
            merge_job_items(&saved["files"], &mut item["files"], "path")?;
        }
        let fields = item.as_object_mut().context("invalid job item")?;
        for (key, value) in saved.as_object().context("invalid stored job item")? {
            if !(id == "path" && key == "ino") && !fields.contains_key(key) {
                fields.insert(key.clone(), value.clone());
            }
        }
    }
    Ok(())
}

fn validate_master_path(root: Option<&str>, storage: &Path) -> Result<()> {
    let path = Path::new(root.context("missing device-link directory")?);
    ensure!(
        path.parent() == Some(storage)
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".SyncUser")),
        "invalid device-link directory"
    );
    Ok(())
}

pub(crate) struct SqliteStore {
    db: Connection,
    storage: PathBuf,
}

fn database_path(storage: &Path) -> PathBuf {
    let dir = fs::canonicalize(storage).unwrap_or_else(|_| storage.to_path_buf());
    dir.join("rustle-sync.sqlite3")
}

impl SqliteStore {
    fn reject_protected_volume(storage: &Path) -> Result<()> {
        match fs::symlink_metadata(storage.join("volume.key")) {
            Ok(_) => anyhow::bail!("Protected volume requires an encrypted storage backend"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("checking for volume protection"),
        }
    }

    pub(super) fn initialize(storage: &Path, initial_peer: Option<PeerId>) -> Result<Self> {
        Self::reject_protected_volume(storage)?;
        use std::os::unix::fs::OpenOptionsExt;
        let path = database_path(storage);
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
            db.execute_batch(SCHEMA)?;
            let peer = initial_peer.unwrap_or_else(generate_peer_id);
            db.execute(
                "INSERT INTO settings VALUES ('peer_id', ?1)",
                [json!(hex::encode(peer)).to_string()],
            )?;
        }
        let store = Self::open(storage)?;
        validate_advanced_rows(&store.db, storage)?;
        store.read_jobs()?;
        if store
            .db
            .prepare("SELECT length FROM partial_stage_progress LIMIT 0")
            .is_err()
        {
            store
                .peer_id()?
                .context("missing peer ID in existing shared volume")?;
            let (_, schema) = SCHEMA
                .split_once("-- BEGIN partial stage tables")
                .context("missing partial-stage schema")?;
            let (schema, _) = schema
                .split_once("-- END partial stage tables")
                .context("invalid partial-stage schema")?;
            store.db.execute_batch(schema)?;
        }
        Ok(store)
    }

    fn read_jobs(&self) -> Result<std::collections::BTreeMap<String, Job>> {
        Self::read_jobs_from(&self.db, &self.storage)
    }

    #[cfg(feature = "protected-db")]
    pub(crate) fn validate_registrations(db: &Connection, storage: &Path) -> Result<()> {
        let mut shares = std::collections::BTreeSet::new();
        let mut query = db.prepare(
            "SELECT f.id, f.config, a.folder IS NOT NULL FROM folders f
            LEFT JOIN advanced_shares a ON a.folder=f.id",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let cfg: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
            let advanced: bool = row.get(2)?;
            ensure!(
                valid_folder_id(&id)
                    && cfg["id"] == id
                    && cfg["name"].is_string()
                    && cfg
                        .get("path")
                        .is_some_and(|p| p.is_null()
                            || p.as_str().is_some_and(|s| Path::new(s).is_absolute())),
                "invalid protected folder registration"
            );
            let key = cfg["key"].as_str().context("missing folder key")?;
            ensure!(key.is_empty() == advanced, "invalid advanced registration");
            let service = cfg
                .get("service")
                .map_or(Some(false), Value::as_bool)
                .context("invalid service flag")?;
            let master = id == MASTER_ID;
            ensure!(
                service == (master || id.starts_with("__job_"))
                    && !(service && advanced)
                    && master == key.starts_with('M'),
                "invalid protected service registration"
            );
            if master {
                validate_master_path(cfg["path"].as_str(), storage)?;
            }
            let format = if advanced {
                "advanced"
            } else {
                ensure!(
                    {
                        let parsed = ShareKey::parse(key)?;
                        parsed.text == key && shares.insert(parsed.share)
                    },
                    "invalid or duplicate protected folder key"
                );
                &key[..1]
            };
            ensure!(
                cfg["format"] == format,
                "unsupported protected folder format"
            );
        }
        Self::read_jobs_from(db, storage)?;
        // Check wire paths even for disconnected roots. Share-level signature
        // checks still run before use.
        let mut index = db.prepare(
            "SELECT path, entry, info, stamp, folder FROM files UNION ALL
            SELECT path, entry, info, baseline, folder FROM partial_files",
        )?;
        let mut entries = index.query([])?;
        while let Some(row) = entries.next()? {
            row.get_ref(4)?.as_str()?;
            let entry = decode(row.get_ref(1)?.as_blob()?)?;
            let main = entry.field("main")?;
            let path = crate::crypto::read_path(main.field("path")?)?;
            ensure!(
                path.join(&b'/') == row.get_ref(0)?.as_blob()?
                    && entry.data("sig")?.len() == 64
                    && main.data("owner")?.len() == 20
                    && matches!(main.num("type")?, 1 | 2 | 3 | 5)
                    && matches!(main.num("state")?, 1 | 2),
                "invalid protected file index"
            );
            main.num("time")?;
            if let Some(info) = row.get_ref(2)?.as_blob_or_null()? {
                decode(info)?.map()?;
            }
            if let Some(stamp) = row.get_ref(3)?.as_blob_or_null()? {
                decode(stamp)?.list()?;
            }
        }
        Ok(())
    }

    fn read_jobs_from(
        db: &Connection,
        storage: &Path,
    ) -> Result<std::collections::BTreeMap<String, Job>> {
        let mut jobs = std::collections::BTreeMap::new();
        let mut query = db.prepare("SELECT id,data FROM transfer_jobs")?;
        for result in query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (id, raw) = result?;
            let job = Job::from_disk_state(storage, &id, &serde_json::from_str(&raw)?)?;
            jobs.insert(id, job);
        }
        let mut registered = std::collections::BTreeSet::new();
        for (id, data) in Self::folders_from::<Value>(db)? {
            let Some(job_id) = id.strip_prefix("__job_") else {
                continue;
            };
            let job = jobs.get(job_id).context("missing persisted transfer job")?;
            ensure!(
                data["id"].as_str() == Some(&id)
                    && data["service"] == true
                    && data["key"].as_str() == Some(job.disk_key()),
                "unsupported transfer job registration"
            );
            if job.active_on_disk() {
                let stage = job.disk_stage(storage);
                ensure!(
                    stage
                        .to_str()
                        .is_some_and(|stage| data["path"].as_str() == Some(stage)),
                    "stored job folder path mismatch"
                );
                registered.insert(job_id.to_owned());
            }
        }
        ensure!(
            jobs.iter()
                .all(|(id, job)| !job.active_on_disk() || registered.contains(id)),
            "active transfer job has no service registration"
        );
        Ok(jobs)
    }

    pub(super) fn load_v1(&self, defaults: Settings) -> Result<State> {
        let advanced_ids: std::collections::BTreeSet<_> = self
            .advanced_rows()?
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        let jobs = self.read_jobs()?;
        let mut folders = std::collections::BTreeMap::new();
        let mut master = None;
        for (local_id, data) in self.folders::<Value>()? {
            read_folder_selection(&data, "selected")?;
            read_folder_selection(&data, "excluded")?;
            if data.get("path") == Some(&Value::Null) {
                // Disconnected shares have no Folder to load the index. Validate
                // wire paths without opening their former root or touching data.
                let mut rows = self
                    .db
                    .prepare("SELECT path,entry FROM files WHERE folder=?1")?;
                let mut rows = rows.query([&local_id])?;
                while let Some(row) = rows.next()? {
                    let entry = decode(&row.get::<_, Vec<u8>>(1)?)?;
                    let path = crate::crypto::read_path(entry.field("main")?.field("path")?)?;
                    ensure!(
                        path.join(&b'/') == row.get::<_, Vec<u8>>(0)?,
                        "file index path mismatch"
                    );
                }
            }
            if advanced_ids.contains(&local_id) {
                ensure!(
                    valid_folder_id(&local_id)
                        && local_id != MASTER_ID
                        && !local_id.starts_with("__job_")
                        && data["id"].as_str() == Some(&local_id)
                        && data["key"].as_str() == Some("")
                        && data["service"] != true,
                    "invalid advanced folder registration"
                );
                continue;
            }
            let key = ShareKey::parse(data["key"].as_str().context("missing stored share key")?)?;
            let is_master = key.kind == b'M';
            let service = data["service"].as_bool().unwrap_or(false);
            let remote_id = hex::encode(&key.share);
            let job_id = local_id.strip_prefix("__job_");
            let job = job_id
                .map(|id| jobs.get(id).context("missing persisted transfer job"))
                .transpose()?;
            ensure!(
                data["id"].as_str() == Some(&local_id)
                    && valid_folder_id(&local_id)
                    && if is_master {
                        local_id == MASTER_ID
                            && service
                            && master.replace(remote_id.clone()).is_none()
                    } else if let Some(job) = job {
                        service && job.identifier()? == remote_id
                    } else {
                        matches!(key.kind, b'A' | b'B' | b'G' | b'H' | b'D' | b'E' | b'F')
                            && local_id != MASTER_ID
                            && !service
                    },
                "unsupported registration in v1 storage"
            );
            let prefs = read_disk_preferences(&data)?;
            let root = match data.get("path") {
                Some(Value::Null) => None,
                Some(Value::String(path)) => Some(path.as_str()),
                _ => anyhow::bail!("invalid stored folder path"),
            };
            if let Some(job) = job {
                if !job.active_on_disk() {
                    continue;
                }
                ensure!(
                    root.map(Path::new).as_ref() == Some(&job.disk_stage(&self.storage).as_path()),
                    "stored job folder path mismatch"
                );
            }
            if is_master {
                validate_master_path(root, &self.storage)?;
            }
            let hosts = data.get("hosts").cloned().unwrap_or_else(|| json!([]));
            let hosts = serde_json::from_value::<Vec<String>>(hosts)?
                .iter()
                .map(|host| KnownHost::parse(host))
                .collect::<Result<_>>()?;
            let native_link = match (
                data.get("native_group").filter(|v| !v.is_null()),
                data.get("native_id").filter(|v| !v.is_null()),
            ) {
                (Some(group), Some(id)) => {
                    let group = group.as_str().context("invalid linked group mapping")?;
                    ensure!(
                        group.len() == 40
                            && hex::decode(group).is_ok()
                            && group.bytes().all(|b| !b.is_ascii_uppercase()),
                        "invalid linked group mapping"
                    );
                    Some((
                        group.to_owned(),
                        id.as_i64().context("invalid linked folder ID")?,
                    ))
                }
                (None, None) => None,
                _ => anyhow::bail!("invalid linked group mapping"),
            };
            let native_pending = match data.get("native_pending") {
                Some(v) => v.as_bool().context("invalid linked publication state")?,
                None => false,
            };
            ensure!(
                !native_pending || native_link.is_some(),
                "invalid linked publication state"
            );
            let entry = Registration {
                path: root.unwrap_or_default().into(),
                native_pending,
                native_link,
                local_id: Some(local_id.clone()),
                secret: key.text,
                name: data["name"].as_str().unwrap_or_default().into(),
                hosts,
                disconnected: root.is_none(),
                job: job_id.map(str::to_owned),
                master: is_master,
                prefs,
            };
            ensure!(
                folders.insert(remote_id, entry).is_none(),
                "duplicate stored share"
            );
        }
        for job in jobs.values().filter(|job| job.active_on_disk()) {
            ensure!(
                folders
                    .get(&job.identifier()?)
                    .is_some_and(|entry| entry.job.is_some()),
                "active transfer job has no service registration"
            );
        }
        let (paused, settings) = self.read_settings(defaults)?;
        Ok(State {
            peer: self
                .peer_id()?
                .context("missing peer ID in existing shared volume")?,
            paused,
            folders,
            settings: Some(settings),
            jobs,
            master,
        })
    }

    fn write_registration(tx: &rusqlite::Transaction<'_>, entry: &Registration) -> Result<()> {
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
        if !data.is_empty() {
            // Validate the old credential/format before a registration update.
            // Do not allow format/key replacement to reinterpret stored paths.
            if !data.contains_key("format") {
                upgrade_selection_encoding(&mut data)?;
            } else {
                let old = Value::Object(data.clone());
                read_folder_selection(&old, "selected")?;
                read_folder_selection(&old, "excluded")?;
            }
        }
        if entry.master
            && data
                .get("key")
                .and_then(Value::as_str)
                .is_some_and(|key| key != entry.secret)
        {
            tx.execute("DELETE FROM files WHERE folder=?1", [id])?;
            tx.execute("DELETE FROM partial_files WHERE folder=?1", [id])?;
            tx.execute("DELETE FROM partial_stage_progress WHERE folder=?1", [id])?;
            data.remove("root_identity");
            data.remove("root_volume_uuid");
            data.remove("root_id_hash");
            data.remove("root_subvolume");
            tx.execute(
                "DELETE FROM settings WHERE name=?1",
                [format!("public:{id}")],
            )?;
        }
        let path = if entry.disconnected {
            Value::Null
        } else {
            json!(entry.path)
        };
        if !path.is_null() && data.get("path").is_some_and(|old| old != &path) {
            // Only the signed history belongs to the share rather than its root.
            tx.execute("UPDATE files SET stamp=NULL WHERE folder=?1", [id])?;
            tx.execute("DELETE FROM partial_files WHERE folder=?1", [id])?;
            tx.execute("DELETE FROM partial_stage_progress WHERE folder=?1", [id])?;
            data.remove("root_identity");
            data.remove("root_volume_uuid");
            data.remove("root_id_hash");
            data.remove("root_subvolume");
        }
        write_disk_preferences(&mut data, &entry.prefs);
        for (key, value) in [
            ("id", json!(id)),
            ("native_pending", json!(entry.native_pending)),
            (
                "native_group",
                json!(entry.native_link.as_ref().map(|(group, _)| group)),
            ),
            (
                "native_id",
                json!(entry.native_link.as_ref().map(|(_, id)| id)),
            ),
            ("name", json!(entry.name)),
            ("service", json!(entry.master || entry.job.is_some())),
            ("key", json!(entry.secret)),
            ("format", json!(folder_format(&entry.secret)?)),
            ("path", path),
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
        Ok(())
    }

    pub(super) fn save_advanced_registration(&mut self, entry: &Registration) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_registration(&tx, entry)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn save_v1(&mut self, state: &State) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: std::collections::BTreeSet<_> = state
            .folders
            .values()
            .filter_map(|entry| entry.local_id.as_deref())
            .collect();
        let existing_ids = {
            let mut query = tx.prepare(
                "SELECT id FROM folders WHERE id NOT IN (SELECT folder FROM advanced_shares)",
            )?;
            let rows = query
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for id in existing_ids
            .into_iter()
            .filter(|id| !ids.contains(id.as_str()))
        {
            tx.execute("DELETE FROM folders WHERE id=?1", [&id])?;
            tx.execute(
                "DELETE FROM settings WHERE name=?1",
                [format!("public:{id}")],
            )?;
        }
        for entry in state.folders.values() {
            Self::write_registration(&tx, entry)?;
        }
        let advanced_rows = {
            let mut query = tx.prepare(
                "SELECT f.id,f.config FROM folders f JOIN advanced_shares a ON a.folder=f.id",
            )?;
            let rows = query.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (id, raw) in advanced_rows {
            let mut data: serde_json::Map<String, Value> = serde_json::from_str(&raw)?;
            if !data.contains_key("format") {
                upgrade_selection_encoding(&mut data)?;
                tx.execute(
                    "UPDATE folders SET config=?2 WHERE id=?1",
                    params![id, serde_json::to_string(&data)?],
                )?;
            }
        }
        let stored_jobs = {
            let mut statement = tx.prepare("SELECT id,data FROM transfer_jobs")?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
            rows
        };
        for id in stored_jobs
            .keys()
            .filter(|id| !state.jobs.contains_key(*id))
        {
            tx.execute("DELETE FROM transfer_jobs WHERE id=?1", [id])?;
        }
        for (id, job) in &state.jobs {
            let mut row: serde_json::Map<String, Value> = stored_jobs
                .get(id)
                .map(|value| serde_json::from_str(value))
                .transpose()?
                .unwrap_or_default();
            let mut current = job.to_disk_state(&self.storage)?;
            for (field, identity) in [("sources", "src_path"), ("delivered_files", "dest_path")] {
                if let Some(old) = row.get(field) {
                    merge_job_items(old, &mut current[field], identity)?;
                }
            }
            let Value::Object(fields) = current else {
                anyhow::bail!("invalid transfer job record")
            };
            if fields
                .iter()
                .all(|(name, value)| row.get(name) == Some(value))
            {
                continue;
            }
            row.extend(fields);
            let row = Value::Object(row);
            Job::from_disk_state(&self.storage, id, &row)?;
            tx.execute(
                "INSERT INTO transfer_jobs VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                params![id, serde_json::to_string(&row)?],
            )?;
        }
        Self::write_settings_to(
            &tx,
            state.peer,
            state.paused,
            state.settings.as_ref().context("missing v1 settings")?,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn advanced_rows(&self) -> Result<Vec<(String, Value, BValue)>> {
        let mut query = self.db.prepare(
            "SELECT a.folder,f.config,a.data FROM advanced_shares a LEFT JOIN folders f ON f.id=a.folder"
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (id, config, data) = row?;
            Ok((
                id,
                serde_json::from_str(&config)?,
                decode_legacy_advanced_record(&data)?,
            ))
        })
        .collect()
    }

    pub(super) fn put_advanced_record(
        &mut self,
        id: &str,
        initial: Option<&Registration>,
        mut data: BValue,
        authenticated_owner: Option<&str>,
    ) -> Result<()> {
        ensure!(
            valid_folder_id(id) && id != MASTER_ID && !id.starts_with("__job_"),
            "invalid advanced registration ID"
        );
        data.map().context("Invalid stored advanced share record")?;
        if data.get("protocol").is_some() || data.get("version").is_some() {
            check_advanced_tags(&data)?;
        }
        data.put("protocol", bytes("advanced"));
        data.put("version", int(1));
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<Vec<u8>> = tx
            .query_row(
                "SELECT data FROM advanced_shares WHERE folder=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(prior) = prior.as_deref() {
            let saved = decode_legacy_advanced_record(prior)?;
            let mut merged = saved.map()?.clone();
            merged.extend(data.map()?.clone());
            if let Some(acl) = saved.get("acl") {
                ensure!(
                    saved.data("root")? == data.data("root")?,
                    "advanced trust root changed"
                );
                merged.insert(b"acl".to_vec(), acl.clone());
            }
            if saved.number_or("revoked", 0)? == 1 {
                merged.insert(b"revoked".to_vec(), int(1));
            }
            data = BValue::Dict(merged);
        }
        let prior_config: Option<String> = tx
            .query_row("SELECT config FROM folders WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        match prior_config {
            None => {
                Self::write_registration(&tx, initial.context("missing advanced registration")?)?;
            }
            Some(prior_config) => {
                ensure!(
                    prior.is_some() && initial.is_none(),
                    "advanced registration ID collision"
                );
                // Invitations and membership updates do not own the general
                // folder configuration. Change hosts only on successful
                // enrollment, retaining all existing fallbacks in order.
                if let Some(owner) = authenticated_owner {
                    let mut saved: serde_json::Map<String, Value> =
                        serde_json::from_str(&prior_config)?;
                    let mut hosts: Vec<String> = saved
                        .get("hosts")
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()?
                        .unwrap_or_default();
                    hosts.retain(|host| host != owner);
                    hosts.insert(0, owner.to_owned());
                    saved.insert("hosts".to_owned(), serde_json::to_value(hosts)?);
                    tx.execute(
                        "UPDATE folders SET config=?2 WHERE id=?1",
                        params![id, serde_json::to_string(&saved)?],
                    )?;
                }
            }
        }
        tx.execute("INSERT INTO advanced_shares VALUES (?1,?2) ON CONFLICT(folder) DO UPDATE SET data=excluded.data",
                   params![id, encode(&data)])?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn put_advanced_acl(
        &mut self,
        id: &str,
        entries: BValue,
        hash: &[u8],
        revoked: bool,
        approval: Option<([u8; 32], &[u8])>,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: Vec<u8> = tx.query_row(
            "SELECT data FROM advanced_shares WHERE folder=?1",
            [id],
            |row| row.get(0),
        )?;
        let mut saved = decode_legacy_advanced_record(&raw)?;
        saved.put("acl", dict([("entries", entries), ("hash", bytes(hash))]));
        if revoked {
            saved.put("revoked", int(1));
        }
        if let Some((member, cert)) = approval {
            let mut members = saved.field("members")?.map()?.clone();
            let entry = members
                .get_mut(member.as_slice())
                .context("persisted member is missing")?;
            ensure!(
                entry.number_or("denied", 0)? != 1,
                "cannot approve a denied member"
            );
            entry.put("access_cert", bytes(cert));
            saved.put("members", BValue::Dict(members));
        }
        tx.execute(
            "UPDATE advanced_shares SET data=?2 WHERE folder=?1",
            params![id, encode(&saved)],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn diagnostics_connection(&mut self) -> &mut Connection {
        &mut self.db
    }

    /// Called only under the daemon's existing exclusive volume lock.
    /// Never silently creates a second or empty volume at this path.
    pub(crate) fn open(storage: &Path) -> Result<Self> {
        Self::reject_protected_volume(storage)?;
        let path = database_path(storage);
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
        db.pragma_update(None, "synchronous", "FULL")?;
        let id: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            id == APPLICATION_ID && version == SCHEMA_VERSION,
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
        Ok(Self {
            db,
            storage: storage.to_path_buf(),
        })
    }

    /// Switch a validated local volume to WAL while its daemon owns the lock.
    /// FULL is required on every connection: durable progress and signed
    /// records must survive a crash, not just a clean shutdown.
    pub(super) fn enable_wal(&self) -> Result<()> {
        let mode: String = self
            .db
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        ensure!(
            mode.eq_ignore_ascii_case("wal"),
            "shared storage does not support WAL"
        );
        // Reading a page attaches the keeper to the WAL. Merely changing
        // journal_mode need not open the WAL until its first read/write.
        let _: i64 = self
            .db
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        Ok(())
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

    pub(crate) fn bind_root_identity(&mut self, id: &str, identity: RootIdentity) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row("SELECT config FROM folders WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        if let Some(raw) = raw {
            let prior_config: Value = serde_json::from_str(&raw)?;
            let previous =
                RootIdentity::from_config(Some(&prior_config)).context(RootUnavailable)?;
            ensure!(
                previous.is_none_or(|prior| prior.accepts(identity)),
                RootUnavailable
            );
            if let Some((old, new)) = previous.and_then(|prior| prior.renumbering(identity)) {
                // One transaction must update all local observations and the
                // root device alias (but never any signed file or piece data).
                for (table, field, partial) in [
                    ("files", "stamp", false),
                    ("partial_files", "baseline", true),
                ] {
                    Self::rebase_fingerprints(&tx, id, table, field, partial, old, new)?;
                }
            }
            let mut config = prior_config
                .as_object()
                .context("invalid folder config")?
                .clone();
            config.insert("root_identity".into(), json!(identity.pair));
            if let Some(uuid) = identity.volume_uuid {
                config.insert("root_volume_uuid".into(), json!(hex::encode(uuid)));
            } else {
                config.remove("root_volume_uuid");
            }
            for (field, value) in [
                ("root_id_hash", identity.marker.map(hex::encode)),
                ("root_subvolume", identity.subvolume.map(hex::encode)),
            ] {
                if let Some(value) = value {
                    config.insert(field.into(), json!(value));
                } else {
                    config.remove(field);
                }
            }
            tx.execute(
                "UPDATE folders SET config=?1 WHERE id=?2",
                params![serde_json::to_string(&config)?, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // Bounded metadata batches, with a strictly advancing path cursor.
    // Every update remains in the caller's immediate SQLite transaction.
    fn rebase_fingerprints(
        tx: &rusqlite::Transaction<'_>,
        folder: &str,
        table: &str,
        field: &str,
        partial: bool,
        old: u64,
        new: u64,
    ) -> Result<()> {
        let select = format!(
            "SELECT path, {field} FROM {table} WHERE folder=?1 AND {field} IS NOT NULL
             AND (?2 IS NULL OR path>?2) ORDER BY path LIMIT 256"
        );
        let update = format!("UPDATE {table} SET {field}=?3 WHERE folder=?1 AND path=?2");
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = {
                let mut stmt = tx.prepare_cached(&select)?;
                let iter = stmt.query_map(params![folder, after.as_deref()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?;
                iter.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if page.is_empty() {
                break;
            }
            for (path, raw) in page {
                if let Some(rebased) = rebase_fingerprint(&raw, partial, old, new)? {
                    tx.execute(&update, params![folder, path, rebased])?;
                }
                after = Some(path);
            }
        }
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
        Self::folders_from(&self.db)
    }

    fn folders_from<T: DeserializeOwned>(db: &Connection) -> Result<Vec<(String, T)>> {
        let mut stmt = db.prepare("SELECT id, config FROM folders ORDER BY id")?;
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

    /// A standalone CLI has no v1 folder registration. Its separate
    /// metadata-only sidecar uses the same tables and values as managed sync.
    pub(crate) fn open_cli_stage(path: &Path, create: bool) -> Result<Option<Self>> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // SQLite NOFOLLOW also rejects symlinked ancestors, including macOS's
        // /var alias. Resolve the cache directory, never the database leaf.
        let name = path
            .file_name()
            .context("missing CLI stage database name")?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = match parent.canonicalize() {
            Ok(parent) => parent,
            Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let path = parent.join(name);
        if create {
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => ensure!(
                metadata.is_file() && metadata.nlink() == 1,
                "CLI stage database is not a regular file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let app: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if app == 0 && version == 0 {
            // Python's one-shot CLI creates only the progress table. Adopt
            // those rows as-is when we first receive signed metadata rather
            // than treating a valid handoff as an unsupported state DB.
            let unrelated: i64 = db.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name != 'partial_stage_progress' AND name NOT LIKE 'sqlite_autoindex_partial_stage_progress_%'",
                [], |r| r.get(0),
            )?;
            ensure!(unrelated == 0, "unsupported CLI stage database contents");
            if !create {
                return Ok(None);
            }
            db.execute_batch(SCHEMA)?;
        } else {
            ensure!(
                app == APPLICATION_ID && version == SCHEMA_VERSION,
                "unsupported CLI stage database schema markers"
            );
        }
        if create {
            db.execute(
                "INSERT OR IGNORE INTO folders(id,config) VALUES ('cli','{}')",
                [],
            )?;
        }
        db.pragma_update(None, "foreign_keys", true)?;
        Ok(Some(Self { db, storage: path }))
    }

    fn non_neg_usize(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<usize> {
        let value: i64 = row.get(idx)?;
        usize::try_from(value).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                idx,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })
    }

    pub(crate) fn stage_ranges(
        &self,
        folder: &str,
        path: &[u8],
        signature: &[u8],
    ) -> Result<std::collections::BTreeMap<usize, usize>> {
        let mut stmt = self.db.prepare(
            "SELECT piece,length FROM partial_stage_progress WHERE folder=?1 AND path=?2 AND signature=?3",
        )?;
        let rows = stmt.query_map(params![folder, path, signature], |r| {
            Ok((Self::non_neg_usize(r, 0)?, Self::non_neg_usize(r, 1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn stage_len(
        &self,
        folder: &str,
        path: &[u8],
        signature: &[u8],
        piece: usize,
    ) -> Result<usize> {
        let piece = i64::try_from(piece).context("piece index exceeds SQLite range")?;
        Ok(self.db.query_row(
            "SELECT length FROM partial_stage_progress WHERE folder=?1 AND path=?2 AND signature=?3 AND piece=?4",
            params![folder, path, signature, piece], |r| Self::non_neg_usize(r, 0),
        ).optional()?.unwrap_or(0))
    }

    pub(crate) fn set_stage_len(
        &self,
        folder: &str,
        path: &[u8],
        signature: &[u8],
        piece: usize,
        length: usize,
    ) -> Result<()> {
        let piece = i64::try_from(piece).context("piece index exceeds SQLite range")?;
        if length == 0 {
            self.db.execute(
                "DELETE FROM partial_stage_progress WHERE folder=?1 AND path=?2 AND signature=?3 AND piece=?4",
                params![folder,path,signature,piece],
            )?;
        } else {
            let length = i64::try_from(length).context("piece length exceeds SQLite range")?;
            self.db.execute(
                "INSERT INTO partial_stage_progress(folder,path,signature,piece,length) VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(folder,path,piece) DO UPDATE SET signature=excluded.signature,length=excluded.length",
                params![folder,path,signature,piece,length],
            )?;
        }
        Ok(())
    }

    pub(crate) fn clear_partial_stage(
        &self,
        folder: &str,
        path: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM partial_stage_progress WHERE folder=?1 AND path=?2 AND signature=?3",
            params![folder, path, signature],
        )?;
        let previous: Option<Vec<u8>> = tx
            .query_row(
                "SELECT entry FROM partial_files WHERE folder=?1 AND path=?2",
                params![folder, path],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(previous) = previous {
            if decode(&previous)?.data("sig")? == signature {
                tx.execute(
                    "DELETE FROM partial_files WHERE folder=?1 AND path=?2",
                    params![folder, path],
                )?;
            }
        }
        tx.commit()?;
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

    pub(crate) fn partial_entry(&self, folder: &str, path: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT entry FROM partial_files WHERE folder = ?1 AND path = ?2")?;
        Ok(stmt
            .query_row(params![folder, path], |row| row.get(0))
            .optional()?)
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

    fn upsert_files(
        tx: &rusqlite::Transaction<'_>,
        folder: &str,
        records: &[FileRow],
    ) -> Result<()> {
        let mut upsert = tx.prepare_cached(
            "INSERT INTO files (folder, path, entry, stamp, info) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(folder, path) DO UPDATE SET entry = excluded.entry,
                stamp = excluded.stamp, info = excluded.info",
        )?;
        for row in records {
            upsert.execute(params![folder, row.path, row.entry, row.stamp, row.info])?;
        }
        Ok(())
    }

    pub(crate) fn put_index_records(
        &mut self,
        folder: &str,
        records: &[FileRow],
        public: Option<&[u8]>,
        finished: impl Fn(&FileRow, &[u8]) -> bool,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::upsert_files(&tx, folder, records)?;
        {
            let mut get = tx.prepare_cached(
                "SELECT entry FROM partial_files WHERE folder = ?1 AND path = ?2",
            )?;
            let mut delete =
                tx.prepare_cached("DELETE FROM partial_files WHERE folder = ?1 AND path = ?2")?;
            for row in records {
                let partial: Option<Vec<u8>> = get
                    .query_row(params![folder, row.path], |r| r.get(0))
                    .optional()?;
                if partial.is_some_and(|part| finished(row, &part)) {
                    delete.execute(params![folder, row.path])?;
                    tx.execute(
                        "DELETE FROM partial_stage_progress WHERE folder=?1 AND path=?2",
                        params![folder, row.path],
                    )?;
                }
            }
        }
        if let Some(public) = public {
            tx.execute(
                "INSERT INTO settings(name,value) VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                params![format!("public:{folder}"), serde_json::to_string(&hex::encode(public))?],
            )?;
        }
        tx.commit()?;
        Ok(())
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
        Self::upsert_files(&tx, folder, records)?;
        for path in finished {
            tx.execute(
                "DELETE FROM partial_files WHERE folder = ?1 AND path = ?2",
                params![folder, path],
            )?;
            tx.execute(
                "DELETE FROM partial_stage_progress WHERE folder=?1 AND path=?2",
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
            let format = folder_format(
                config
                    .get("key")
                    .and_then(Value::as_str)
                    .context("missing stored share key")?,
            )?
            .to_owned();
            config.insert("format".into(), json!(format));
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
    fn verified_apfs_rebase_is_atomic_and_preserves_signed_rows() -> Result<()> {
        let state = tempfile::tempdir()?;
        let mut store = SqliteStore::initialize(state.path(), Some([1; 20]))?;
        let before = RootIdentity {
            pair: [10, 123],
            volume_uuid: Some([1; 16]),
            marker: Some([3; 32]),
            subvolume: None,
        };
        let after = RootIdentity {
            pair: [20, 123],
            ..before
        };
        store.db.execute(
            "INSERT INTO folders (id, config) VALUES (?1, ?2)",
            params![
                "share",
                json!({
                    "root_identity": before.pair,
                    "root_volume_uuid": hex::encode([1;16]),
                    "root_id_hash": hex::encode([3;32]),
                    "other": "untouched"
                })
                .to_string()
            ],
        )?;
        let row = |path: &[u8], stamp: &[u8]| FileRow {
            path: path.to_vec(),
            entry: b"signed manifest fixture".to_vec(),
            stamp: Some(stamp.to_vec()),
            info: Some(b"piece info fixture".to_vec()),
        };
        let file = row(b"a-file", b"li10ei5ei99ei1000ei2000ee");
        let nested = row(b"b-nested", b"li42ei6ei100ei1001ei2002ee");
        let directory = row(b"c-dir", b"li10ei7ei16877ee");
        let attr = row(b"d-attribute", b"l5:xattri10ei8e20:12345678901234567890e");
        let malformed = row(b"z-malformed", b"li10ei2ee");
        store.put_files("share", &[file, nested, directory, attr, malformed], &[])?;
        let partial = row(b"pending", b"li10ei9ei55ei1003ei2004ee");
        store.put_partial("share", &partial)?;
        let original = store.files("share")?;
        let original_partial = store.partials("share")?;
        let original_config = store.folder_config("share")?;
        assert!(store.bind_root_identity("share", after).is_err());
        assert_eq!(store.files("share")?, original);
        assert_eq!(store.partials("share")?, original_partial);
        assert_eq!(store.folder_config("share")?, original_config);
        assert!(store
            .bind_root_identity(
                "share",
                RootIdentity {
                    volume_uuid: Some([2; 16]),
                    ..after
                }
            )
            .is_err());
        store.db.execute(
            "DELETE FROM files WHERE folder=?1 AND path=?2",
            params!["share", b"z-malformed".as_slice()],
        )?;
        store.bind_root_identity("share", after)?;
        let expected = [
            row(b"a-file", b"li20ei5ei99ei1000ei2000ee"),
            row(b"b-nested", b"li42ei6ei100ei1001ei2002ee"),
            row(b"c-dir", b"li20ei7ei16877ee"),
            row(b"d-attribute", b"l5:xattri20ei8e20:12345678901234567890e"),
        ];
        assert_eq!(store.files("share")?, expected);
        assert_eq!(
            store.partials("share")?,
            [row(b"pending", b"li20ei9ei55ei1003ei2004ee")]
        );
        let config = store.folder_config("share")?.unwrap();
        assert_eq!(RootIdentity::from_config(Some(&config))?, Some(after));
        assert_eq!(config["other"], "untouched");
        Ok(())
    }

    #[test]
    fn folder_selections_use_hex_bytes_without_reinterpreting_legacy_names() -> Result<()> {
        let key = ShareKey::generate(Some(2), Some(false))?.text;
        let mut old = json!({"key": key, "selected": ["ff", "nested/�"], "excluded": ["nested/fe"], "extension": true});
        upgrade_selection_encoding(old.as_object_mut().unwrap())?;
        assert_eq!(old["format"], "A");
        assert_eq!(old["selected"], json!(["6666", "6e65737465642fefbfbd"]));
        assert_eq!(old["excluded"], json!(["6e65737465642f6665"]));
        assert_eq!(old["extension"], true);
        old["selected"] = json!(["6666", "ff", "6e65737465642fff", "6e65737465642fefbfbd"]);
        let paths = read_folder_selection(&old, "selected")?;
        for path in [
            vec![b"ff".to_vec()],
            vec![vec![0xff]],
            vec![b"nested".to_vec(), vec![0xff]],
            vec![b"nested".to_vec(), "�".as_bytes().to_vec()],
        ] {
            assert!(paths.contains(&path));
        }
        for invalid in ["FF", "ff 00", "f", "2e2e", "2f61", "2e73796e63", "610062"] {
            old["selected"] = json!([invalid]);
            assert!(
                read_folder_selection(&old, "selected").is_err(),
                "{invalid}"
            );
        }
        old["selected"] = json!([1]);
        assert!(read_folder_selection(&old, "selected").is_err());
        old["selected"] = json!([]);
        old["excluded"] = json!("ff");
        assert!(read_folder_selection(&old, "excluded").is_err());
        old["format"] = json!("B");
        assert!(read_folder_selection(&old, "selected").is_err());
        old["format"] = Value::Null;
        assert!(read_folder_selection(&old, "selected").is_err());
        Ok(())
    }

    #[test]
    fn receive_job_write_failure_rolls_back_service_registration() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut store = SqliteStore::initialize(tmp.path(), Some([9; 20]))?;
        let id = "fixture-a";
        let key = ShareKey::generate(Some(2), Some(false))?.text;
        let stage = tmp.path().join(".TransferJobs").join(id).join("recv");
        let raw = json!({
            "id": id, "master": false, "job_type": 5, "state": 3, "key": key,
            "name": "test", "dest_path": tmp.path().join("destination"),
            "staging_path": stage, "created_at": 42,
        });
        let job = Job::from_disk_state(tmp.path(), id, &raw)?;
        assert_eq!(job.to_disk_state(tmp.path())?["ttl"], 3 * 86400);
        let mut unlimited = raw.clone();
        unlimited["ttl"] = json!(0);
        let unlimited = Job::from_disk_state(tmp.path(), id, &unlimited)?;
        assert_eq!(unlimited.to_disk_state(tmp.path())?["ttl"], 0);
        let registration = Registration {
            path: stage,
            secret: key,
            native_pending: false,
            native_link: None,
            local_id: Some(format!("__job_{id}")),
            hosts: vec![],
            name: "test".into(),
            disconnected: false,
            job: Some(id.into()),
            master: false,
            prefs: Preferences::default(),
        };
        let state = State {
            peer: [9; 20],
            paused: false,
            settings: Some(Settings::startup(&serde_json::from_value(json!({}))?)?),
            folders: [(job.identifier()?, registration)].into(),
            jobs: [(id.into(), job)].into(),
            master: None,
        };
        store.db.execute_batch(
            "CREATE TRIGGER reject_job AFTER INSERT ON transfer_jobs
             BEGIN SELECT RAISE(ABORT, 'test job write failed'); END",
        )?;
        let error = store.save_v1(&state).unwrap_err();
        assert!(format!("{error:#}").contains("test job write failed"));
        drop(store);
        let mut store = SqliteStore::open(tmp.path())?;
        assert!(store.folders::<Value>()?.is_empty());
        let read_job = |store: &SqliteStore| -> Result<Option<Value>> {
            let row: Option<String> = store
                .db
                .query_row("SELECT data FROM transfer_jobs WHERE id=?1", [id], |row| {
                    row.get(0)
                })
                .optional()?;
            Ok(row.map(|data| serde_json::from_str(&data)).transpose()?)
        };
        assert!(read_job(&store)?.is_none());

        store.db.execute_batch("DROP TRIGGER reject_job")?;
        store.save_v1(&state)?;
        assert_eq!(store.folders::<Value>()?[0].0, format!("__job_{id}"));
        assert_eq!(read_job(&store)?.context("missing job")?["id"], json!(id));

        let mut extended = raw;
        extended["future_extension"] = json!({"kept": true});
        store.db.execute(
            "UPDATE transfer_jobs SET data=?1 WHERE id=?2",
            params![serde_json::to_string(&extended)?, id],
        )?;
        store.save_v1(&state)?;
        assert_eq!(
            read_job(&store)?.context("missing updated job")?["future_extension"],
            json!({"kept": true})
        );
        Ok(())
    }

    #[test]
    fn native_group_mapping_survives_v1_reopen() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut store = SqliteStore::initialize(tmp.path(), Some([9; 20]))?;
        let key = ShareKey::parse(&format!("A{}", "A".repeat(32)))?;
        let share = hex::encode(&key.share);
        let scope = "ab".repeat(20);
        let registration = Registration {
            path: PathBuf::new(),
            secret: key.text,
            local_id: Some("42".into()),
            native_link: Some((scope.clone(), i64::MIN)),
            native_pending: true,
            hosts: Vec::new(),
            name: "linked".into(),
            disconnected: true,
            job: None,
            master: false,
            prefs: Preferences::default(),
        };
        let defaults = Settings::startup(&serde_json::from_value(json!({}))?)?;
        store.save_v1(&State {
            peer: [9; 20],
            paused: false,
            settings: Some(defaults.clone()),
            folders: [(share.clone(), registration)].into(),
            jobs: Default::default(),
            master: None,
        })?;
        drop(store);
        let store = SqliteStore::open(tmp.path())?;
        let state = store.load_v1(defaults)?;
        let restored = &state.folders[&share];
        assert_eq!(restored.local_id.as_deref(), Some("42"));
        assert_eq!(restored.native_link, Some((scope, i64::MIN)));
        assert!(restored.native_pending);
        Ok(())
    }

    #[test]
    fn read_and_update_python_tables_without_replacing_unrelated_state() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("rustle-sync.sqlite3");
        let db = Connection::open(&path)?;
        db.execute_batch(SCHEMA)?;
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
    fn durable_wal_commit_visible_to_second_connection_and_checkpointed_on_close() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let keeper = SqliteStore::initialize(tmp.path(), Some([9; 20]))?;
        keeper.enable_wal()?;
        {
            let mut writer = SqliteStore::open(tmp.path())?;
            let mode: String = writer
                .db
                .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
            let synchronous: i64 = writer
                .db
                .pragma_query_value(None, "synchronous", |row| row.get(0))?;
            assert_eq!(mode, "wal");
            assert_eq!(synchronous, 2); // FULL, not NORMAL.
            writer.put_settings(&[("fixture", 42)])?;
        }
        assert!(tmp.path().join("rustle-sync.sqlite3-wal").metadata()?.len() > 0);
        assert_eq!(keeper.setting::<i64>("fixture")?, Some(42));
        drop(keeper);
        assert!(!tmp.path().join("rustle-sync.sqlite3-wal").exists());
        assert_eq!(
            SqliteStore::open(tmp.path())?.setting::<i64>("fixture")?,
            Some(42)
        );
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
            assert!(SqliteStore::initialize(tmp.path(), None).is_err());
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
