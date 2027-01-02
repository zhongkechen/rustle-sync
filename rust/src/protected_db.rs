// SPDX-License-Identifier: MPL-2.0
//! SQLCipher backend for ADR 0001. It is not yet available in the daemon.

use anyhow::{ensure, Context, Result};
use openssl::rand::rand_bytes;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use crate::{
    daemon::sqlite_store::{validate_advanced_rows, SqliteStore, StoredFingerprint},
    protected_object::{decode_reference_record, verify_referenced, Purpose, MAX_REFERENCE_PARTS},
    volume_key::VolumeKey,
};

const SCHEMA: &str = include_str!("daemon/storage_schema.sql");
const PROTECTED_SCHEMA: &str = include_str!("protected_schema.sql");
const APPLICATION_ID: i64 = 0x52534c53;
const SCHEMA_VERSION: i64 = 1;

/// Initialize a new database. The caller owns the private directory and holds
/// the volume lock. Never use this to convert or replace an existing database.
pub fn create(path: &Path, key: &VolumeKey) -> Result<Connection> {
    create_with_identity(path, key, || {
        let mut peer_id = [0u8; 20];
        rand_bytes(&mut peer_id)?;
        // Preserve the standard new-ID prefix while retaining fallible entropy.
        peer_id[0] = 0x20;
        Ok(hex::encode(peer_id))
    })
}

fn create_with_identity(
    path: &Path,
    key: &VolumeKey,
    new_identity: impl FnOnce() -> Result<String>,
) -> Result<Connection> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (body, tail) = SCHEMA
        .rsplit_once("\nCOMMIT;")
        .context("Invalid shared schema transaction")?;
    ensure!(tail.trim().is_empty(), "Invalid shared schema transaction");
    let staging = tempfile::Builder::new()
        .prefix(".protected-db-")
        .tempdir_in(parent)?;
    let stage = staging.path().join("database");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage)?;
    {
        let db = connect(&stage, key, false)?;
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        ensure!(
            mode == "delete",
            "Could not initialize protected rollback journal"
        );
        db.execute_batch(body)?;
        db.execute_batch(PROTECTED_SCHEMA)?;
        db.execute(
            "INSERT INTO settings VALUES ('peer_id', ?1)",
            [serde_json::to_string(&new_identity()?)?],
        )?;
        validate(&db)?;
        db.execute_batch("COMMIT;")?;
        db.close().map_err(|(_, error)| error)?;
    }
    file.sync_all()?;
    fs::hard_link(&stage, path)?;
    fs::File::open(parent)?.sync_all()?;
    open(path, key)
}

/// Open existing state under the caller's exclusive volume lock.
pub fn open(path: &Path, key: &VolumeKey) -> Result<Connection> {
    let absolute = std::path::absolute(path)?;
    inspect(&absolute, key, preflight)?;
    let db = connect(&absolute, key, false)?;
    validate(&db)?;
    Ok(db)
}

fn inspect(
    path: &Path,
    key: &VolumeKey,
    inspect_view: impl FnOnce(&Connection, &Path) -> Result<()>,
) -> Result<()> {
    let absolute = std::path::absolute(path)?;
    let storage = absolute
        .parent()
        .context("missing volume directory")?
        .canonicalize()?;
    let name = absolute.file_name().context("missing volume filename")?;
    let mut files = Vec::new();
    for suffix in ["", "-wal", "-journal", "-shm"] {
        let mut leaf = name.to_owned();
        leaf.push(suffix);
        let file = storage.join(leaf);
        match file.symlink_metadata() {
            Err(e) if !suffix.is_empty() && e.kind() == std::io::ErrorKind::NotFound => continue,
            result => ensure!(result?.is_file(), "Protected state must use regular files"),
        }
        if suffix != "-shm" {
            files.push((suffix, file));
        }
    }
    // A writable connection can checkpoint even on a failed open. Immutable
    // readers ignore WAL, so recover outstanding logs on private copies only.
    if files.len() == 1 {
        inspect_view(&connect(&absolute, key, true)?, &storage)?;
    } else {
        let temp = tempfile::Builder::new()
            .prefix(".protected-check-")
            .tempdir()?;
        for (suffix, source) in files {
            fs::copy(source, temp.path().join(format!("state{suffix}")))?;
        }
        inspect_view(&connect(&temp.path().join("state"), key, false)?, &storage)?;
    }
    Ok(())
}

/// Authenticate all committed object references from the read-only recovered
/// view. Hold the volume lock. Resolve archive roots through the caller's
/// trusted store mapping, never by interpreting persisted bytes as a path.
/// Budgets cover all mappings and repeated extents; no ownership or GC claim.
pub fn verify_volume_references(
    path: &Path,
    key: &VolumeKey,
    volume_objects: &Path,
    archive_objects: &BTreeMap<Vec<u8>, PathBuf>,
    mut max_mappings: usize,
    mut max_parts: usize,
    mut max_bytes: u64,
) -> Result<()> {
    inspect(path, key, |db, storage| {
        preflight(db, storage)?;
        let mut query = db.prepare(
            "SELECT purpose, root, data FROM object_refs ORDER BY folder, purpose, root, path",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            max_mappings = max_mappings
                .checked_sub(1)
                .context("Protected volume mapping budget exceeded")?;
            let purpose = match row.get::<_, i64>(0)? {
                1 => Purpose::Partial,
                2 => Purpose::Archive,
                3 => Purpose::DeviceLink,
                4 => Purpose::Transfer,
                _ => anyhow::bail!("Invalid protected object purpose"),
            };
            let root = row.get_ref(1)?.as_blob()?;
            let record = row.get_ref(2)?.as_blob()?;
            let parts = decode_reference_record(record, max_parts)?;
            let mut size = 0u64;
            for part in &parts {
                max_bytes = max_bytes
                    .checked_sub(part.length)
                    .context("Protected volume byte budget exceeded")?;
                size += part.length;
            }
            max_parts -= parts.len();
            let objects = if matches!(purpose, Purpose::Archive) {
                archive_objects
                    .get(root)
                    .context("Missing trusted archive object store")?
                    .as_path()
            } else {
                volume_objects
            };
            verify_referenced(objects, key, purpose, record, parts.len(), size)?;
        }
        Ok(())
    })
}

/// Metadata from a previously observed and hashed archive file. The archive
/// mapping resolves the raw, relative `stored` path, never a physical name.
pub struct ArchiveRecord<'a> {
    pub id: &'a str,
    pub path: &'a [u8],
    pub stored: &'a [u8],
    pub hash: &'a [u8],
    pub archived_at: i64,
    pub mode: u32,
    pub reason: &'a str,
    pub stamp: &'a [u8],
}

/// Publish a new archive owner with its authenticated object mapping. Hold
/// the exclusive volume lock; supply trusted stores and durable generations.
/// The same volume key authenticates the objects and opens the database.
/// This authenticates reference bytes, not the caller's archive digest.
/// A failed transaction does not remove an owner or any immutable generation.
#[allow(clippy::too_many_arguments)]
pub fn commit_archive(
    database: &Path,
    key: &VolumeKey,
    archive_objects: &BTreeMap<Vec<u8>, PathBuf>,
    folder: &str,
    root: &[u8],
    owner: &ArchiveRecord<'_>,
    reference: &[u8],
    max_parts: usize,
    max_bytes: u64,
) -> Result<()> {
    use crate::{crypto::safe_component, folder::visible_name};
    let store = archive_objects
        .get(root)
        .context("Missing trusted archive object store")?;
    let path = owner.path.split(|&byte| byte == b'/').collect::<Vec<_>>();
    let stored = owner.stored.split(|&byte| byte == b'/').collect::<Vec<_>>();
    ensure!(
        root.starts_with(b"/")
            && !root.contains(&0)
            && (1..=128).contains(&folder.len())
            && folder
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !owner.id.is_empty()
            && (1..=32).contains(&path.len())
            && path.iter().all(|part| visible_name(part))
            && (1..=32).contains(&stored.len())
            && stored.iter().all(|part| safe_component(part))
            && !owner.hash.is_empty()
            && owner.archived_at >= 0
            && owner.mode <= 0o777,
        "Invalid protected archive owner"
    );
    let stamp = StoredFingerprint::decode(owner.stamp)?;
    ensure!(
        stamp.encode()? == owner.stamp,
        "Invalid protected archive stamp"
    );
    let parts = decode_reference_record(reference, max_parts)?;
    ensure!(
        parts.iter().map(|part| part.length).sum::<u64>() == stamp.size,
        "Protected archive extent differs from its owner stamp"
    );
    verify_referenced(
        store,
        key,
        Purpose::Archive,
        reference,
        max_parts,
        max_bytes,
    )?;
    let mut db = open(database, key)?;
    let foreign_keys: i64 = db.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
    let synchronous: i64 = db.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    ensure!(
        db.is_autocommit() && foreign_keys == 1 && synchronous >= 2,
        "Protected archive publication requires a durable transaction"
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO archives VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            folder,
            root,
            owner.id,
            owner.path,
            owner.stored,
            owner.hash,
            owner.archived_at,
            owner.mode,
            owner.reason,
            owner.stamp
        ],
    )?;
    tx.execute(
        "INSERT INTO object_refs VALUES (?1, 2, ?2, ?3, ?4)",
        params![folder, root, owner.stored, reference],
    )?;
    tx.commit()?;
    Ok(())
}

fn preflight(db: &Connection, storage: &Path) -> Result<()> {
    validate(db)?;
    ensure!(
        !db.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "dangling protected volume registration"
    );
    validate_advanced_rows(db, storage)?;
    SqliteStore::validate_registrations(db, storage)?;
    let mut query = db.prepare("SELECT config FROM folders")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let config: serde_json::Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
        for field in ["selected", "excluded"] {
            crate::protected_selection::read_selection(&config, field)?;
        }
    }
    validate_references(db)
}

fn connect(path: &Path, key: &VolumeKey, immutable: bool) -> Result<Connection> {
    let db = if immutable {
        let mut uri =
            url::Url::from_file_path(path).map_err(|_| anyhow::anyhow!("invalid database path"))?;
        uri.set_query(Some("mode=ro&immutable=1"));
        Connection::open_with_flags(
            uri.as_str(),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?
    } else {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?
    };
    // No schema query or page read before setting the key. Ensure unknown
    // PRAGMAs cannot silently devolve into using stock, plaintext SQLite.
    let version: String = db
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .context("SQLCipher provider is required")?;
    ensure!(version.starts_with("4."), "Unsupported SQLCipher provider");
    // SQLCipher's literal x'...' bypasses passphrase derivation. Only hex
    // generated from a fixed-width key is interpolated; never trace this SQL.
    let raw = key.database_key()?;
    db.pragma_update(None, "key", format!("x'{}'", hex::encode(raw)))
        .map_err(|_| anyhow::anyhow!("Could not set database key"))?;
    db.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA cipher_use_hmac = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(db)
}

fn validate(db: &Connection) -> Result<()> {
    let app: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(
        (app, version) == (APPLICATION_ID, SCHEMA_VERSION),
        "Unsupported protected shared state"
    );
    db.prepare(include_str!("protected_preflight.sql"))?;
    let features: Option<String> = db
        .query_row(
            "SELECT value FROM settings WHERE name='required_features'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    // The original draft predates the manifest. No post-v1 features are supported yet.
    if let Some(raw) = features {
        ensure!(
            serde_json::from_str::<Vec<String>>(&raw)?.is_empty(),
            "Unsupported required volume features"
        );
    }
    let name: String = db
        .query_row(
            "SELECT value FROM settings WHERE name='peer_id'",
            [],
            |row| row.get(0),
        )
        .context("Missing peer ID in existing protected volume")?;
    let peer_id: String = serde_json::from_str(&name).context("Invalid persisted peer ID")?;
    ensure!(
        peer_id.len() == 40 && peer_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid persisted peer ID"
    );
    Ok(())
}

fn validate_references(db: &Connection) -> Result<()> {
    ensure!(
        !db.prepare(
            "SELECT 1 FROM archives a LEFT JOIN object_refs o ON o.folder=a.folder AND o.purpose=2
        AND o.root=a.root AND o.path=a.stored WHERE o.folder IS NULL LIMIT 1"
        )?
        .exists([])?,
        "missing protected archive reference"
    );
    let mut query = db.prepare("SELECT purpose, root, path, data FROM object_refs")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let purpose: i64 = row.get(0)?;
        let root = row.get_ref(1)?.as_blob()?;
        let path = row.get_ref(2)?.as_blob()?;
        ensure!(
            !path.is_empty()
                && match purpose {
                    2 => root.starts_with(b"/"),
                    1 | 3 | 4 => root.is_empty(),
                    _ => false,
                },
            "invalid protected object mapping"
        );
        decode_reference_record(row.get_ref(3)?.as_blob()?, MAX_REFERENCE_PARTS)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_bootstrap_leaves_destination_absent() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("database");
        let key = VolumeKey::generate()?;
        assert!(create_with_identity(&path, &key, || Ok("invalid".into())).is_err());
        assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
        let db = create(&path, &key)?;
        validate(&db)?;
        Ok(())
    }
}
