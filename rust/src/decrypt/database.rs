// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use crate::bencode::{bytes, decode, dict, int, Value, MAX_RECORD};
use crate::crypto::{
    decrypt_epart, decrypt_path, path_value, read_path, sha1, RelativePath, ShareKey,
};
use crate::folder::open_share_file;

use super::{signed_entry, ReplicaEntry};

pub(super) fn read(
    path: &Path,
    replica: &Path,
    key: &ShareKey,
    public: Option<VerifyingKey>,
    mut export: impl FnMut(ReplicaEntry) -> Result<()>,
) -> Result<()> {
    let db = open(path)?;
    if has_table(&db, "folders")? && has_table(&db, "files")? {
        let app: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            app == crate::daemon::sqlite_store::APPLICATION_ID
                && version == crate::daemon::sqlite_store::SCHEMA_VERSION,
            "unsupported Rustle Sync SQLite storage format"
        );
        v1(&db, replica, key, public, &mut export)?;
    } else if has_table(&db, "meta")? {
        split(
            &db,
            path,
            replica,
            key,
            public.context("split replica recovery with an E key requires --public-key-file")?,
            &mut export,
        )?;
    } else {
        bail!("unrecognized encrypted replica database");
    }
    ensure_stopped(path)
}

pub(crate) fn ensure_stopped(path: &Path) -> Result<()> {
    ensure!(path.is_file(), "replica database does not exist");
    for suffix in ["-wal", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match fs::metadata(sidecar) {
            Ok(status) => ensure!(
                status.len() == 0,
                "database has pending SQLite state; use a clean stopped snapshot"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(crate) fn open(path: &Path) -> Result<Connection> {
    ensure_stopped(path)?;
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}")?;
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(db)
}

pub(crate) fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
            [name],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn v1(
    db: &Connection,
    replica: &Path,
    key: &ShareKey,
    public: Option<VerifyingKey>,
    export: &mut impl FnMut(ReplicaEntry) -> Result<()>,
) -> Result<()> {
    let mut folders = db.prepare("SELECT id, config FROM folders")?;
    let mut folders = folders.query([])?;
    let mut matches = Vec::new();
    let mut exact = Vec::new();
    while let Some(folder) = folders.next()? {
        let id: String = folder.get(0)?;
        let config: String = folder.get(1)?;
        let config: serde_json::Value = serde_json::from_str(&config)?;
        if let (Some(secret), Some(directory)) = (config["key"].as_str(), config["path"].as_str()) {
            if ShareKey::parse(secret)
                .is_ok_and(|folder_key| folder_key.kind == b'F' && folder_key.share == key.share)
            {
                if Path::new(directory)
                    .canonicalize()
                    .is_ok_and(|path| path == replica)
                {
                    exact.push(id.clone());
                }
                matches.push(id);
            }
        }
    }
    let ids = if exact.is_empty() { &matches } else { &exact };
    ensure!(
        ids.len() == 1,
        "database must identify one matching ciphertext replica"
    );
    let id = &ids[0];
    let public = if let Some(public) = public {
        public
    } else {
        let row: String = db.query_row(
            "SELECT value FROM settings WHERE name=?",
            [format!("public:{id}")],
            |row| row.get(0),
        )?;
        let encoded: String = serde_json::from_str(&row)?;
        key.verify_public(&hex::decode(encoded)?)
            .context("invalid replica public key")?
    };
    let mut query = db.prepare("SELECT entry, info FROM files WHERE folder=?")?;
    let mut files = query.query([id])?;
    while let Some(row) = files.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        let info: Option<Vec<u8>> = row.get(1)?;
        let entry = decode(&bytes)?;
        key.verify(&public, &entry)?;
        if let Some(entry) = signed_entry(entry, info.as_deref().map(decode).transpose()?, key)? {
            export(entry)?;
        }
    }
    Ok(())
}

pub(crate) enum Field<'a> {
    Bytes(&'a [u8]),
    Number(u64),
}

pub(crate) fn fields(blob: &[u8]) -> Result<Vec<(u8, Field<'_>)>> {
    let mut blob = blob
        .strip_prefix(b"1SFE\0")
        .context("unsupported replica index record")?;
    ensure!(
        !blob.is_empty() && blob.len() < MAX_RECORD,
        "invalid encrypted replica record length"
    );
    let mut fields = Vec::new();
    while !blob.is_empty() {
        let (header, tail) = blob
            .split_at_checked(2)
            .context("truncated replica index header")?;
        blob = tail;
        let (encoding, tag) = (header[0], header[1]);
        let length = match encoding {
            1 => {
                let (size, tail) = blob
                    .split_at_checked(4)
                    .context("truncated replica field size")?;
                blob = tail;
                u32::from_le_bytes(size.try_into().unwrap()) as usize
            }
            2..=5 => 1 << (encoding - 2),
            _ => bail!("unknown replica index field encoding"),
        };
        let (data, tail) = blob
            .split_at_checked(length)
            .context("truncated replica index field")?;
        blob = tail;
        let value = if encoding == 1 {
            Field::Bytes(data)
        } else {
            let mut number = [0; 8];
            number[..length].copy_from_slice(data);
            Field::Number(u64::from_le_bytes(number))
        };
        fields.push((tag, value));
    }
    Ok(fields)
}

pub(crate) fn value_bytes<'a>(fields: &BTreeMap<u8, Field<'a>>, key: u8) -> Result<&'a [u8]> {
    match fields.get(&key) {
        Some(Field::Bytes(value)) => Ok(value),
        _ => bail!("missing replica index byte field {key}"),
    }
}

pub(crate) fn number(
    fields: &BTreeMap<u8, Field<'_>>,
    key: u8,
    default: Option<u64>,
) -> Result<u64> {
    match fields.get(&key) {
        Some(Field::Number(value)) => Ok(*value),
        None => default.context("missing replica index number"),
        _ => bail!("invalid replica index number"),
    }
}

/// Reconstruct the signed wire fields from a split database row.
/// Ciphertext-only rows already store encrypted wire paths and metadata.
pub(crate) fn index_main(
    row: &BTreeMap<u8, Field<'_>>,
    path: &RelativePath,
    ciphertext_only: bool,
) -> Result<Value> {
    let kind = number(row, 4, None)?;
    ensure!((1..=5).contains(&kind), "unknown index entry type");
    let val = |field, default| -> Result<Value> {
        Ok(Value::Int(number(row, field, default)?.try_into()?))
    };
    let mut main = dict([
        ("type", int(if kind == 4 { 1 } else { kind as usize })),
        ("path", path_value(path)),
        ("state", val(2, None)?),
        ("time", val(3, None)?),
        ("owner", bytes(value_bytes(row, 0x0b)?)),
        ("otime", val(0x1f, Some(0))?),
    ]);
    if ciphertext_only {
        main.put("epart", bytes(value_bytes(row, 0x0c)?));
    }
    if matches!(kind, 1 | 4 | 5) {
        let size = val(6, Some(0))?;
        if size.int()? != 0 {
            main.put("hash", bytes(value_bytes(row, 7)?));
            main.put("npieces", val(8, None)?);
        }
        main.put("size", size);
    }
    if matches!(kind, 1 | 2 | 4) {
        main.put("perm", val(0x0a, None)?);
    }
    if matches!(kind, 1 | 4) && !ciphertext_only {
        main.put(
            "mtime",
            val(if row.contains_key(&0x15) { 0x15 } else { 5 }, None)?,
        );
    }
    if kind == 3 {
        main.put("link", bytes(value_bytes(row, 9)?));
    }
    if !ciphertext_only {
        let ctime = number(row, 0x2f, Some(u64::MAX))?;
        if ctime != u64::MAX {
            main.put("ctime", Value::Int(ctime.try_into()?));
        }
        if let Ok(tag) = value_bytes(row, 0x2d) {
            if !tag.is_empty() {
                main.put(
                    "etag",
                    bytes(tag.split(|byte| *byte == 0).next().unwrap_or_default()),
                );
            }
        }
        let write = number(row, 0x32, Some(0))? & 3;
        if write != 0 {
            main.put("write_times", int(write as usize));
        }
    }
    Ok(main)
}

fn split(
    db: &Connection,
    path: &Path,
    replica: &Path,
    key: &ShareKey,
    public: VerifyingKey,
    export: &mut impl FnMut(ReplicaEntry) -> Result<()>,
) -> Result<()> {
    let mut mark = Vec::new();
    open_share_file(replica, &[b".sync".to_vec(), b"ID".to_vec()])?
        .take(29)
        .read_to_end(&mut mark)?;
    ensure!(
        mark.len() == 28 && mark[..20] == key.share,
        "key does not match the encrypted replica"
    );
    ensure!(
        path.extension().is_some_and(|suffix| suffix == "db")
            && !path
                .file_name()
                .is_some_and(|name| name.as_bytes().ends_with(b".files.db")),
        "use the main .db file of a split database"
    );
    let index_path = path.with_extension("files.db");
    let index = open(&index_path)?;
    let mut query = index.prepare("SELECT CAST(path AS BLOB), data FROM files")?;
    let mut rows = query.query([])?;
    let encryption = key.encryption.context("missing replica encryption key")?;
    while let Some(row) = rows.next()? {
        let sql_path: Vec<u8> = row.get(0)?;
        let raw: Vec<u8> = row.get(1)?;
        let fields_map: BTreeMap<u8, Field<'_>> = fields(&raw)?.into_iter().collect();
        let mut wire: RelativePath = Vec::new();
        for (tag, field) in fields(value_bytes(&fields_map, 0x20)?)? {
            if tag == 1 {
                let Field::Bytes(part) = field else {
                    bail!("invalid replica path")
                };
                wire.push(part.to_vec());
            }
        }
        wire = read_path(&path_value(&wire))?;
        ensure!(
            wire.join(&b'/') == sql_path,
            "database path differs from encrypted index"
        );
        ensure!(
            matches!(number(&fields_map, 4, None)?, 1 | 2 | 4 | 5),
            "invalid replica index entry type"
        );
        let main = index_main(&fields_map, &wire, true)?;
        let entry = dict([
            ("main", main),
            (
                "sig",
                bytes(
                    value_bytes(&fields_map, 0x0d).context("missing replica manifest signature")?,
                ),
            ),
        ]);
        key.verify(&public, &entry)
            .context("replica manifest signature did not verify")?;
        let main = entry.field("main")?;
        let state = main.num("state")?;
        if state == 2 {
            continue;
        }
        ensure!(state == 1, "unknown replica index state");
        let path = decrypt_path(&wire, &encryption)?;
        let inner = decrypt_epart(main.data("epart")?, main.num("time")? as u32, &encryption)?;
        let kind = inner.num("type")?;
        ensure!(
            matches!(
                (number(&fields_map, 4, None)?, kind),
                (1, 1) | (2, 2) | (4, 1 | 3 | 4) | (5, 5)
            ),
            "invalid replica index entry type"
        );
        let kind = if kind == 4 { 1 } else { kind as usize };
        let size = usize::try_from(main.number_or("size", 0)?)?;
        ensure!(size <= i64::MAX as usize, "replica file size exceeds limit");
        let mut logical = dict([
            ("path", path_value(&path)),
            ("type", int(kind)),
            ("size", int(size)),
        ]);
        for field in ["mtime", "link"] {
            if let Some(value) = inner.get(field) {
                logical.put(field, value.clone());
            }
        }
        let info = if kind == 1 && size != 0 {
            let digest = main.data("hash")?;
            let metadata: Vec<u8> =
                db.query_row("SELECT data FROM meta WHERE hash=?", [digest], |row| {
                    row.get(0)
                })?;
            ensure!(
                sha1(&[&metadata]) == digest,
                "encrypted piece metadata did not verify"
            );
            logical.put("hash", bytes(digest));
            logical.put("npieces", Value::Int(main.num("npieces")?));
            Some(decode(&metadata)?.field("info")?.clone())
        } else {
            None
        };
        export(ReplicaEntry {
            wire,
            logical,
            info,
            external: true,
        })?;
    }
    ensure_stopped(&index_path)
}
