// SPDX-License-Identifier: MPL-2.0
//! SQLCipher backend for ADR 0001. It is not yet available in the daemon.

use anyhow::{ensure, Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};

use crate::volume_key::VolumeKey;

const SCHEMA: &str = include_str!("daemon/storage_schema.sql");
const APPLICATION_ID: i64 = 0x52534c53;
const SCHEMA_VERSION: i64 = 1;

/// Initialize a new database. The caller owns the private directory and holds
/// the volume lock. Never use this to convert or replace an existing database.
pub fn create(path: &Path, key: &VolumeKey) -> Result<Connection> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let db = connect(path, key)?;
    db.execute_batch(SCHEMA)?;
    validate(&db)?;
    Ok(db)
}

/// Open an existing encrypted, initialized database without creating a file.
pub fn open(path: &Path, key: &VolumeKey) -> Result<Connection> {
    let db = connect(path, key)?;
    validate(&db)?;
    Ok(db)
}

fn connect(path: &Path, key: &VolumeKey) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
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
    Ok(())
}
