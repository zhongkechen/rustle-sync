// SPDX-License-Identifier: MPL-2.0
#![cfg(all(unix, feature = "protected-db"))]

use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use rustle_sync::protected_object::{decode_reference_record, encode_reference_record, ObjectPart};
use rustle_sync::{protected_db, volume_key::VolumeKey};
use std::{fs, path::Path, process::Command};

const MARKER: &str = "adr1-secret-synthetic-database-fixture";

fn assert_ciphertext(path: &Path) -> Result<()> {
    let raw = fs::read(path)?;
    ensure!(!raw.starts_with(b"SQLite format 3\0"));
    ensure!(!raw.windows(MARKER.len()).any(|p| p == MARKER.as_bytes()));
    Ok(())
}

fn value(db: &Connection, name: &str) -> rusqlite::Result<String> {
    db.query_row("SELECT value FROM settings WHERE name=?1", [name], |r| {
        r.get(0)
    })
}

#[test]
fn wrong_key_and_corrupt_page_rejected_and_wal_is_encrypted() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let database = tmp.path().join("test.sqlite");
    let key = VolumeKey::generate()?;
    assert!(protected_db::open(&database, &key).is_err());
    assert!(!database.exists());

    let db = protected_db::create(&database, &key)?;
    assert!(protected_db::create(&database, &key).is_err());
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    assert_eq!(mode, "wal");
    db.execute("INSERT INTO settings VALUES ('rust',?1)", [MARKER])?;
    assert_eq!(value(&db, "rust")?, MARKER);
    let wal = database.with_extension("sqlite-wal");
    assert!(fs::metadata(&wal)?.len() > 32);
    assert_ciphertext(&wal)?;
    drop(db);
    assert_ciphertext(&database)?;
    assert!(protected_db::open(&database, &VolumeKey::generate()?).is_err());
    assert_eq!(
        value(&protected_db::open(&database, &key)?, "rust")?,
        MARKER
    );

    let mut raw = fs::read(&database)?;
    raw[100] ^= 1;
    fs::write(&database, raw)?;
    assert!(protected_db::open(&database, &key).is_err());
    Ok(())
}

fn put_rust_archive(db: &mut Connection) -> Result<()> {
    let tx = db.transaction()?;
    use rustle_sync::protected_selection::encode_selection_path;
    let config = serde_json::json!({
        "id": "rust-folder", "key": "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "name": "test", "path": null, "format": "B",
        "selected": [encode_selection_path(b"a/b")?, encode_selection_path(b"a/\xff")?],
        "excluded": [encode_selection_path(b"a/\xef\xbf\xbd")?],
    });
    tx.execute(
        "INSERT INTO folders VALUES ('rust-folder', ?1)",
        [config.to_string()],
    )?;
    tx.execute(
        "INSERT INTO archives VALUES ('rust-folder', ?1, 'r', ?2, ?3, ?4, 0, 0, 'fixture', ?5)",
        params![
            &b"/archive"[..],
            &b"old"[..],
            &b"rust-stored"[..],
            &b"h"[..],
            &b"le"[..]
        ],
    )?;
    let parts = [ObjectPart {
        object_id: [b'r'; 32],
        generation: [b'R'; 32],
        length: 4,
    }];
    tx.execute(
        "INSERT INTO object_refs VALUES ('rust-folder', 2, ?1, ?2, ?3)",
        params![
            &b"/archive"[..],
            &b"rust-stored"[..],
            encode_reference_record(&parts, 2)?
        ],
    )?;
    tx.commit()?;
    Ok(())
}

#[test]
fn invalid_reference_rolls_back_with_archive_owner() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("database");
    let key = VolumeKey::generate()?;
    let mut db = protected_db::create(&path, &key)?;
    put_rust_archive(&mut db)?;
    let before: Vec<u8> = db.query_row(
        "SELECT data FROM object_refs WHERE folder='rust-folder'",
        [],
        |r| r.get(0),
    )?;
    let tx = db.transaction()?;
    tx.execute("UPDATE archives SET stored=?1", [&b"incomplete"[..]])?;
    assert!(tx.execute("UPDATE object_refs SET root=X''", []).is_err());
    tx.rollback()?;
    drop(db);
    let reopened = protected_db::open(&path, &key)?;
    let pair: (Vec<u8>, Vec<u8>) = reopened.query_row(
        "SELECT archives.stored, object_refs.data FROM archives JOIN object_refs
         ON archives.folder=object_refs.folder AND archives.root=object_refs.root
         AND archives.stored=object_refs.path",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(pair, (b"rust-stored".to_vec(), before));
    assert!(reopened
        .execute("DELETE FROM folders WHERE id='rust-folder'", [])
        .is_err());
    Ok(())
}

#[test]
fn publish_authenticated_archive_atomically_across_backends() -> Result<()> {
    use rustle_sync::protected_db::ArchiveRecord;
    use rustle_sync::protected_object::{seal_durable, Purpose};
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir()?;
    let database = tmp.path().join("database");
    let objects = tmp.path().join("archive-objects");
    fs::create_dir(&objects)?;
    let stores = BTreeMap::from([(b"/archive".to_vec(), objects.clone())]);
    let key = VolumeKey::generate()?;
    let credential = std::array::from_fn(|i| i as u8);
    let keyfile = tmp.path().join("key");
    fs::write(&keyfile, key.wrap(&credential, None)?)?;
    let object_id = [19; 32];
    let generation = seal_durable(
        &b"rust"[..],
        &objects,
        &key,
        Purpose::Archive,
        &object_id,
        4,
    )?;
    let generation_path = objects
        .join(hex::encode(object_id))
        .join(hex::encode(generation));
    let ciphertext = fs::read(&generation_path)?;
    let reference = encode_reference_record(
        &[ObjectPart {
            object_id,
            generation,
            length: 4,
        }],
        1,
    )?;
    let owner = ArchiveRecord {
        id: "rust",
        path: b"source",
        stored: b"rust-stored",
        hash: &[1; 20],
        archived_at: 1,
        mode: 0o644,
        reason: "fixture",
        stamp: b"li1ei2ei4ei0ei0ee",
    };
    let db = protected_db::create(&database, &key)?;
    db.execute("INSERT INTO folders VALUES ('rust-folder', ?1)",
        [r#"{"id":"rust-folder","key":"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","name":"test","path":null,"format":"B"}"#])?;
    drop(db);
    let commit = |owner: &ArchiveRecord<'_>, limit: u64| {
        protected_db::commit_archive(
            &database,
            &key,
            &stores,
            "rust-folder",
            b"/archive",
            owner,
            &reference,
            1,
            limit,
        )
    };
    let counts = |db: &Connection| -> rusqlite::Result<(i64, i64)> {
        db.query_row(
            "SELECT (SELECT count(*) FROM archives), (SELECT count(*) FROM object_refs)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    };
    assert!(commit(&owner, 3).is_err());
    let wrong_size = ArchiveRecord {
        stamp: b"li1ei2ei3ei0ei0ee",
        ..owner
    };
    assert!(commit(&wrong_size, 4).is_err());
    let mut damaged = ciphertext.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&generation_path, &damaged)?;
    assert!(commit(&owner, 4).is_err());
    // A valid generation under a different volume key must not become
    // associated with the wrong encrypted database.
    let other_key = VolumeKey::generate()?;
    let other_id = [21; 32];
    let other_generation = seal_durable(
        &b"rust"[..],
        &objects,
        &other_key,
        Purpose::Archive,
        &other_id,
        4,
    )?;
    let other_reference = encode_reference_record(
        &[ObjectPart {
            object_id: other_id,
            generation: other_generation,
            length: 4,
        }],
        1,
    )?;
    assert!(protected_db::commit_archive(
        &database,
        &other_key,
        &stores,
        "rust-folder",
        b"/archive",
        &owner,
        &other_reference,
        1,
        4
    )
    .is_err());
    let db = protected_db::open(&database, &key)?;
    assert_eq!(counts(&db)?, (0, 0));
    fs::write(&generation_path, &ciphertext)?;
    // Force the second statement to fail, after owner insertion. A real
    // encrypted SQL transaction must not leak an owner row.
    db.execute_batch("CREATE TRIGGER reject_ref BEFORE INSERT ON object_refs BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;")?;
    drop(db);
    assert!(commit(&owner, 4).is_err());
    let db = protected_db::open(&database, &key)?;
    assert_eq!(counts(&db)?, (0, 0));
    db.execute_batch("DROP TRIGGER reject_ref")?;
    drop(db);
    commit(&owner, 4)?;
    assert!(commit(&owner, 4).is_err());
    let db = protected_db::open(&database, &key)?;
    assert_eq!(counts(&db)?, (1, 1));
    assert_eq!(fs::read(&generation_path)?, ciphertext);
    drop(db);

    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON")
        .context("Set RUSTLE_SQLCIPHER_PYTHON to a Python with the protected-db extra installed")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    ensure!(Command::new(python)
        .arg(script)
        .arg("archive-publication")
        .arg(&database)
        .arg(&keyfile)
        .status()?
        .success());
    let reopened = protected_db::open(&database, &key)?;
    assert_eq!(counts(&reopened)?, (2, 2));
    let stored: Vec<u8> = reopened.query_row(
        "SELECT data FROM object_refs WHERE path=?1",
        [&b"rust-stored"[..]],
        |row| row.get(0),
    )?;
    assert_eq!(stored, reference);
    assert_eq!(fs::read(&generation_path)?, ciphertext);
    drop(reopened);
    protected_db::verify_volume_references(&database, &key, &objects, &stores, 2, 2, 9)?;
    Ok(())
}

#[test]
fn authenticate_complete_volume_inventory_without_original_writes() -> Result<()> {
    use rustle_sync::protected_object::{seal_durable, Purpose};
    use std::collections::BTreeMap;
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("database");
    let volume_objects = tmp.path().join("volume-objects");
    let archive_objects = tmp.path().join("archive-objects");
    fs::create_dir(&volume_objects)?;
    fs::create_dir(&archive_objects)?;
    let key = VolumeKey::generate()?;
    let credential = std::array::from_fn(|i| i as u8);
    let keyfile = tmp.path().join("key");
    fs::write(&keyfile, key.wrap(&credential, None)?)?;
    let mut parts = Vec::new();
    for (object_id, bytes) in [([1; 32], &b"abc"[..]), ([2; 32], &b"de"[..])] {
        parts.push(ObjectPart {
            object_id,
            generation: seal_durable(
                bytes,
                &volume_objects,
                &key,
                Purpose::Partial,
                &object_id,
                bytes.len() as u64,
            )?,
            length: bytes.len() as u64,
        });
    }
    let object_id = [3; 32];
    let generation = seal_durable(
        &b"arch"[..],
        &archive_objects,
        &key,
        Purpose::Archive,
        &object_id,
        4,
    )?;
    let archive = archive_objects
        .join(hex::encode(object_id))
        .join(hex::encode(generation));
    {
        let mut db = protected_db::create(&path, &key)?;
        put_rust_archive(&mut db)?;
        db.execute(
            "UPDATE object_refs SET data=?1 WHERE purpose=2",
            [encode_reference_record(
                &[ObjectPart {
                    object_id,
                    generation,
                    length: 4,
                }],
                1,
            )?],
        )?;
        db.execute(
            "INSERT INTO object_refs VALUES ('rust-folder', 1, X'', X'70617274', ?1)",
            [encode_reference_record(&parts, 2)?],
        )?;
    }
    let before = fs::read(&path)?;
    let stores = BTreeMap::from([(b"/archive".to_vec(), archive_objects)]);
    protected_db::verify_volume_references(&path, &key, &volume_objects, &stores, 2, 3, 9)?;
    for (mappings, parts, bytes) in [(1, 3, 9), (2, 2, 9), (2, 3, 8)] {
        assert!(protected_db::verify_volume_references(
            &path,
            &key,
            &volume_objects,
            &stores,
            mappings,
            parts,
            bytes
        )
        .is_err());
    }
    assert!(protected_db::verify_volume_references(
        &path,
        &key,
        &volume_objects,
        &BTreeMap::new(),
        2,
        3,
        9
    )
    .is_err());
    assert_eq!(fs::read(&path)?, before);
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON")
        .context("Set RUSTLE_SQLCIPHER_PYTHON to a Python with the protected-db extra installed")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    ensure!(Command::new(&python)
        .arg(&script)
        .arg("inventory-verify")
        .arg(&path)
        .arg(&keyfile)
        .status()?
        .success());
    let mut damaged = fs::read(&archive)?;
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&archive, &damaged)?;
    assert!(
        protected_db::verify_volume_references(&path, &key, &volume_objects, &stores, 2, 3, 9)
            .is_err()
    );
    ensure!(Command::new(&python)
        .arg(&script)
        .arg("inventory-reject")
        .arg(&path)
        .arg(&keyfile)
        .status()?
        .success());
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read(&archive)?, damaged);
    // Restore the valid archive; commit another reference only to WAL which
    // names a missing object, then abruptly exit before checkpoint.
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&archive, damaged)?;
    assert_eq!(
        Command::new(&python)
            .arg(&script)
            .arg("inventory-wal-crash")
            .arg(&path)
            .arg(&keyfile)
            .status()?
            .code(),
        Some(73)
    );
    let snapshot = || -> Result<BTreeMap<String, Vec<u8>>> {
        [
            "database",
            "database-wal",
            "database-shm",
            "database-journal",
        ]
        .into_iter()
        .filter(|name| tmp.path().join(name).exists())
        .map(|name| Ok((name.to_string(), fs::read(tmp.path().join(name))?)))
        .collect()
    };
    let before_wal = snapshot()?;
    assert!(before_wal.contains_key("database-wal"));
    assert!(before_wal["database"] == fs::read(tmp.path().join("wal-baseline"))?);
    assert!(protected_db::verify_volume_references(
        &path,
        &key,
        &volume_objects,
        &stores,
        3,
        4,
        10
    )
    .is_err());
    ensure!(
        snapshot()? == before_wal,
        "Read-only inventory verification changed original database or log files"
    );
    ensure!(Command::new(&python)
        .arg(&script)
        .arg("inventory-wal-reject")
        .arg(&path)
        .arg(&keyfile)
        .status()?
        .success());
    ensure!(
        snapshot()? == before_wal,
        "Read-only inventory verification changed original database or log files"
    );
    Ok(())
}

#[test]
fn real_python_rust_sqlcipher_handoff_in_both_directions() -> Result<()> {
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON")
        .context("Set RUSTLE_SQLCIPHER_PYTHON to a Python with the protected-db extra installed")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    let tmp = tempfile::tempdir()?;
    let key = VolumeKey::generate()?;
    let credential = std::array::from_fn(|i| i as u8);
    let keyfile = tmp.path().join("synthetic.volume.key");
    fs::write(&keyfile, key.wrap(&credential, None)?)?;
    let boot = tmp.path().join("bootstrap-retry");
    ensure!(
        Command::new(&python)
            .arg(&script)
            .arg("bootstrap-failure")
            .arg(&boot)
            .arg(&keyfile)
            .status()?
            .success(),
        "Python SQLCipher bootstrap isolation check failed"
    );
    assert_ciphertext(&boot)?;
    let identity = value(&protected_db::open(&boot, &key)?, "peer_id")?;
    let generated: String = serde_json::from_str(&identity)?;
    assert_eq!(generated.len(), 40);
    assert!(generated.starts_with("20"));
    let bytes = fs::read(&boot)?;
    assert!(protected_db::create(&boot, &key).is_err());
    assert_eq!(fs::read(&boot)?, bytes);

    let crash = tmp.path().join("interrupted");
    assert_eq!(
        Command::new(&python)
            .arg(&script)
            .arg("bootstrap-crash")
            .arg(&crash)
            .arg(&keyfile)
            .status()?
            .code(),
        Some(73),
    );
    assert!(!crash.exists());
    assert!(protected_db::open(&crash, &key).is_err());
    drop(protected_db::create(&crash, &key)?);
    assert_ciphertext(&crash)?;

    for first in ["rust", "python"] {
        let path = tmp.path().join(first);
        let mode = if first == "rust" {
            let mut db = protected_db::create(&path, &key)?;
            let tx = db.transaction()?;
            tx.execute("INSERT INTO settings VALUES ('rust', ?1)", [MARKER])?;
            tx.commit()?;
            put_rust_archive(&mut db)?;
            "update"
        } else {
            "create"
        };
        let status = Command::new(&python)
            .arg(&script)
            .arg(mode)
            .arg(&path)
            .arg(&keyfile)
            .status()?;
        ensure!(status.success(), "Python SQLCipher fixture failed");
        assert_ciphertext(&path)?;
        let mut db = protected_db::open(&path, &key)?;
        assert_eq!(value(&db, "python")?, MARKER);
        let folder = if first == "rust" {
            "rust-folder"
        } else {
            "python-folder"
        };
        let raw: String =
            db.query_row("SELECT config FROM folders WHERE id=?1", [folder], |row| {
                row.get(0)
            })?;
        let config: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(
            rustle_sync::protected_selection::read_selection(&config, "selected")?,
            vec![b"a/b".to_vec(), b"a/\xff".to_vec()]
        );
        assert_eq!(
            rustle_sync::protected_selection::read_selection(&config, "excluded")?,
            if first == "rust" {
                vec![b"a/\xef\xbf\xbd".to_vec(), b"a/\xfe".to_vec()]
            } else {
                vec![b"a/\xef\xbf\xbd".to_vec()]
            }
        );

        if first == "python" {
            let blob: Vec<u8> = db.query_row(
                "SELECT object_refs.data FROM archives JOIN object_refs
                 ON archives.folder=object_refs.folder AND archives.root=object_refs.root
                 AND archives.stored=object_refs.path WHERE archives.folder='python-folder'",
                [],
                |r| r.get(0),
            )?;
            let parts = decode_reference_record(&blob, 2)?;
            assert_eq!(
                parts,
                vec![ObjectPart {
                    object_id: [b'p'; 32],
                    generation: [b'P'; 32],
                    length: 6
                }]
            );
            assert_eq!(encode_reference_record(&parts, 2)?, blob);
            put_rust_archive(&mut db)?;
            db.execute("INSERT INTO settings VALUES ('rust', ?1)", [MARKER])?;
            drop(db);
            assert!(Command::new(&python)
                .arg(&script)
                .arg("update")
                .arg(&path)
                .arg(&keyfile)
                .status()?
                .success());
        } else {
            drop(db);
        }

        // Keep genuine protected state and alter only the authenticated schema
        // version. This is a rejection fixture, not a released successor format.
        let db = protected_db::open(&path, &key)?;
        db.pragma_update(None, "user_version", 2)?;
        drop(db);
        let before = fs::read(&path)?;
        let error = protected_db::open(&path, &key).unwrap_err();
        assert!(error
            .to_string()
            .contains("Unsupported protected shared state"));
        assert_eq!(fs::read(&path)?, before);
        ensure!(Command::new(&python)
            .arg(&script)
            .arg("unsupported-schema")
            .arg(&path)
            .arg(&keyfile)
            .status()?
            .success());
        assert_eq!(fs::read(&path)?, before);
        for suffix in ["-journal", "-wal", "-shm"] {
            assert!(!path.with_file_name(format!("{first}{suffix}")).exists());
        }
    }
    Ok(())
}

#[test]
fn rust_and_python_exchange_authenticated_objects() -> Result<()> {
    use rustle_sync::protected_object::{
        open_object, seal_durable, stage_referenced, verify_referenced, Purpose,
    };
    use std::io::Read;
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON")
        .context("Set RUSTLE_SQLCIPHER_PYTHON to a Python with the protected-db extra installed")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_object_handoff.py");
    let tmp = tempfile::tempdir()?;
    let key = VolumeKey::generate()?;
    let keyfile = tmp.path().join("synthetic.volume.key");
    let credential = std::array::from_fn(|i| i as u8);
    fs::write(&keyfile, key.wrap(&credential, None)?)?;
    let payload: Vec<u8> = (0..(2 * (1 << 20) + 7)).map(|i| (i % 251) as u8).collect();
    let object = [b'x'; 32];
    let objects = tmp.path().join("objects");
    fs::create_dir(&objects)?;
    let generation = seal_durable(
        &payload[..],
        &objects,
        &key,
        Purpose::Archive,
        &object,
        payload.len() as u64,
    )?;
    fs::write(tmp.path().join("rust-generation"), generation)?;
    let stage = tmp.path().join("stage");
    fs::create_dir(&stage)?;
    let mut parts = Vec::new();
    for (id, content) in [([b'm'; 32], &payload[..101]), ([b'n'; 32], &payload[101..])] {
        let length = content.len() as u64;
        let generation = seal_durable(content, &objects, &key, Purpose::Archive, &id, length)?;
        parts.push(ObjectPart {
            object_id: id,
            generation,
            length,
        });
    }
    fs::write(
        tmp.path().join("rust-parts"),
        encode_reference_record(&parts, 2)?,
    )?;

    ensure!(Command::new(python)
        .arg(script)
        .arg(&keyfile)
        .arg(tmp.path())
        .arg(payload.len().to_string())
        .status()?
        .success());
    assert_eq!(fs::read(tmp.path().join("python-verified"))?, payload);
    let python_parts = fs::read(tmp.path().join("python-parts"))?;
    verify_referenced(
        &objects,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64,
    )?;
    for (purpose, limit) in [
        (Purpose::Archive, payload.len()),
        (Purpose::Transfer, payload.len() - 1),
    ] {
        assert!(
            verify_referenced(&objects, &key, purpose, &python_parts, 2, limit as u64).is_err()
        );
    }
    let mut staged = Vec::new();
    stage_referenced(
        &objects,
        &stage,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64,
    )?
    .read_to_end(&mut staged)?;
    assert_eq!(staged, payload);
    let tail = decode_reference_record(&python_parts, 2)?.pop().unwrap();
    let path = objects
        .join(hex::encode(tail.object_id))
        .join(hex::encode(tail.generation));
    let original_tail = fs::read(&path)?;
    let mut corrupt = original_tail.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&path, &corrupt)?;
    assert!(verify_referenced(
        &objects,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64,
    )
    .is_err());
    assert_eq!(fs::read(&path)?, corrupt);
    fs::write(&path, &original_tail)?;
    let saved = path.with_extension("saved");
    fs::rename(&path, &saved)?;
    assert!(verify_referenced(
        &objects,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64,
    )
    .is_err());

    std::os::unix::fs::symlink(&saved, &path)?;
    assert!(verify_referenced(
        &objects,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64,
    )
    .is_err());

    assert!(stage_referenced(
        &objects,
        &stage,
        &key,
        Purpose::Transfer,
        &python_parts,
        2,
        payload.len() as u64
    )
    .is_err());
    assert_eq!(fs::read(&saved)?, original_tail);
    assert_eq!(fs::read_dir(&stage)?.count(), 0);

    let python_generation: [u8; 32] = fs::read(tmp.path().join("python-generation"))?
        .try_into()
        .unwrap();
    let versions = objects.join(hex::encode(object));
    let python_object = fs::read(versions.join(hex::encode(python_generation)))?;
    assert_eq!(fs::read_dir(versions)?.count(), 2);
    let mut out = Vec::new();
    open_object(
        &python_object[..],
        &mut out,
        &key,
        Purpose::Transfer,
        &object,
        &python_generation,
        payload.len() as u64,
    )?;
    assert_eq!(out, payload);
    for incorrect in [payload.len() - 1, payload.len() + 1] {
        let mut rejected = Vec::new();
        let err = open_object(
            &python_object[..],
            &mut rejected,
            &key,
            Purpose::Transfer,
            &object,
            &python_generation,
            incorrect as u64,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("extent differs from its reference"));
        assert!(rejected.is_empty());
    }
    let mut corrupted = python_object.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    assert!(open_object(
        &corrupted[..],
        std::io::sink(),
        &key,
        Purpose::Transfer,
        &object,
        &python_generation,
        payload.len() as u64,
    )
    .is_err());
    assert!(open_object(
        &python_object[..last],
        std::io::sink(),
        &key,
        Purpose::Transfer,
        &object,
        &python_generation,
        payload.len() as u64,
    )
    .is_err());
    assert!(open_object(
        &python_object[..],
        std::io::sink(),
        &key,
        Purpose::Archive,
        &object,
        &python_generation,
        payload.len() as u64,
    )
    .is_err());
    Ok(())
}

#[test]
fn rotate_protected_header_without_rekeying_ciphertext() -> Result<()> {
    use rustle_sync::protected_credentials::{credential, rotate};
    use std::{fs::File, os::unix::fs::PermissionsExt};

    let work = tempfile::tempdir()?;
    let volume = work.path().join("volume");
    fs::create_dir(&volume)?;
    let external = work.path().join("unlock");
    let (old, rescue, new, new_rescue) = ([1; 32], [2; 32], [3; 32], [4; 32]);
    fs::write(&external, old)?;
    fs::set_permissions(&external, fs::Permissions::from_mode(0o600))?;
    assert_eq!(credential(&volume, &external)?, old);
    let alias = work.path().join("alias");
    std::os::unix::fs::symlink(&external, &alias)?;
    assert!(credential(&volume, &alias).is_err());
    let key = VolumeKey::generate()?;
    let path = volume.join("volume.key");
    let original = key.wrap(&old, Some(&rescue))?;
    fs::write(&path, &original)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let database = volume.join("database");
    {
        let db = protected_db::create(&database, &key)?;
        db.execute("INSERT INTO settings VALUES ('rust',?1)", [MARKER])?;
    }
    let old_database = fs::read(&database)?;
    assert!(rotate(&volume, &old, false, &new, None).is_err());
    let guard = File::open(volume.join("daemon.lock"))?;
    fs2::FileExt::try_lock_exclusive(&guard)?;
    assert!(rotate(&volume, &old, false, &new, Some(&new_rescue)).is_err());
    drop(guard);
    assert_eq!(fs::read(&path)?, original);
    rotate(&volume, &rescue, true, &new, Some(&new_rescue))?;
    let updated = fs::read(&path)?;
    assert!(VolumeKey::unlock(&updated, &old, false).is_err());
    assert_eq!(
        VolumeKey::unlock(&updated, &new_rescue, true)?.database_key()?,
        key.database_key()?
    );
    let reopened = VolumeKey::unlock(&updated, &new, false)?;
    assert_eq!(
        value(&protected_db::open(&database, &reopened)?, "rust")?,
        MARKER
    );
    assert_eq!(fs::read(&database)?, old_database);
    Ok(())
}

#[test]
fn rollback_journal_has_no_plaintext_and_rollback_preserves_data() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let database = tmp.path().join("test.sqlite");
    let key = VolumeKey::generate()?;
    let db = protected_db::create(&database, &key)?;
    assert_eq!(
        db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get::<_, String>(0))?,
        "delete"
    );
    db.execute("INSERT INTO settings VALUES ('rust',?1)", [MARKER])?;
    db.execute_batch(
        "BEGIN IMMEDIATE; UPDATE settings SET value = 'replacement' WHERE name = 'rust';",
    )?;
    let journal = database.with_extension("sqlite-journal");
    assert!(fs::metadata(&journal)?.len() > 512);
    assert_ciphertext(&journal)?;
    db.execute_batch("ROLLBACK")?;
    assert_eq!(value(&db, "rust")?, MARKER);
    assert!(!journal.exists());
    Ok(())
}

#[test]
fn durable_object_publish_keeps_prior_generation_on_failure() -> Result<()> {
    use rustle_sync::protected_object::{open_object, seal_durable, Purpose};
    use std::fs::File;
    let tmp = tempfile::tempdir()?;
    let key = VolumeKey::generate()?;
    let object_id = [2; 32];
    let generation = seal_durable(
        &b"first"[..],
        tmp.path(),
        &key,
        Purpose::Archive,
        &object_id,
        5,
    )?;
    let versions = tmp.path().join(hex::encode(object_id));
    let target = versions.join(hex::encode(generation));
    assert!(seal_durable(&b"x"[..], tmp.path(), &key, Purpose::Archive, &object_id, 2).is_err());
    assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
    assert_eq!(fs::read_dir(versions)?.count(), 1);
    let mut out = Vec::new();
    open_object(
        File::open(target)?,
        &mut out,
        &key,
        Purpose::Archive,
        &object_id,
        &generation,
        5,
    )?;
    assert_eq!(out, b"first");
    Ok(())
}

#[test]
fn missing_protected_peer_id_is_not_silently_replaced() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let database = tmp.path().join("test.sqlite");
    let key = VolumeKey::generate()?;
    {
        let db = protected_db::create(&database, &key)?;
        let generated: String = serde_json::from_str(&value(&db, "peer_id")?)?;
        assert_eq!(generated.len(), 40);
        assert!(generated.starts_with("20"));
        db.execute("DELETE FROM settings WHERE name='peer_id'", [])?;
    }
    let bytes = fs::read(&database)?;
    assert!(protected_db::open(&database, &key).is_err());
    assert_eq!(fs::read(&database)?, bytes);
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON").context("Missing SQLCipher Python")?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    let keyfile = tmp.path().join("synthetic.volume.key");
    fs::write(&keyfile, key.wrap(&std::array::from_fn(|i| i as u8), None)?)?;
    ensure!(Command::new(python)
        .arg(fixture)
        .arg("missing")
        .arg(&database)
        .arg(&keyfile)
        .status()?
        .success());
    Ok(())
}

#[test]
fn protected_open_refuses_unsupported_advanced_before_mutation() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let database = tmp.path().join("test.sqlite");
    let key = VolumeKey::generate()?;
    {
        let db = protected_db::create(&database, &key)?;
        db.execute("INSERT INTO folders VALUES ('fixture', '{}')", [])?;
        db.execute(
            "INSERT INTO advanced_shares VALUES ('fixture', ?1)",
            [b"d8:protocol11:advanced-pq7:versioni1ee".as_slice()],
        )?;
    }
    let before = fs::read(&database)?;
    let error = protected_db::open(&database, &key).unwrap_err();
    assert!(error
        .to_string()
        .contains("Unsupported stored advanced share"));
    assert_eq!(fs::read(&database)?, before);
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON").context("Missing SQLCipher Python")?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    let keyfile = tmp.path().join("synthetic.volume.key");
    fs::write(&keyfile, key.wrap(&std::array::from_fn(|i| i as u8), None)?)?;
    ensure!(Command::new(python)
        .arg(fixture)
        .arg("unsupported-advanced")
        .arg(&database)
        .arg(&keyfile)
        .status()?
        .success());
    Ok(())
}

#[test]
fn durable_publish_rejects_symlink_for_object_directory() -> Result<()> {
    use rustle_sync::protected_object::{seal_durable, Purpose};
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("objects");
    let other = tmp.path().join("unrelated");
    fs::create_dir(&root)?;
    fs::create_dir(&other)?;
    let object = [3; 32];
    std::os::unix::fs::symlink(&other, root.join(hex::encode(object)))?;
    let key = VolumeKey::generate()?;
    assert!(seal_durable(&b"abc"[..], &root, &key, Purpose::Partial, &object, 3).is_err());
    assert_eq!(fs::read_dir(other)?.count(), 0);
    Ok(())
}

#[test]
fn both_readers_reject_incompatible_state_without_writes() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("state.sqlite");
    let key = VolumeKey::generate()?;
    let keyfile = tmp.path().join("volume.key");
    fs::write(&keyfile, key.wrap(&std::array::from_fn(|i| i as u8), None)?)?;
    let python = std::env::var_os("RUSTLE_SQLCIPHER_PYTHON").context("Missing SQLCipher Python")?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/protected_db_handoff.py");
    let run = |mode: &str| -> Result<()> {
        ensure!(Command::new(&python)
            .arg(&fixture)
            .arg(mode)
            .arg(&path)
            .arg(&keyfile)
            .status()?
            .success());
        Ok(())
    };
    for (mode, suffix) in [("crash-wal", "-wal"), ("crash-journal", "-journal")] {
        let recovery = tempfile::tempdir()?;
        let database = recovery.path().join("state");
        let status = Command::new(&python)
            .arg(&fixture)
            .arg(mode)
            .arg(&database)
            .arg(&keyfile)
            .status()?;
        ensure!(status.code() == Some(73));
        ensure!(
            recovery
                .path()
                .join(format!("state{suffix}"))
                .metadata()?
                .len()
                > 0
        );
        let snapshot = || -> Result<std::collections::BTreeMap<_, _>> {
            fs::read_dir(recovery.path())?
                .map(|file| {
                    let file = file?;
                    Ok((file.file_name(), fs::read(file.path())?))
                })
                .collect()
        };
        let before = snapshot()?;
        ensure!(protected_db::open(&database, &key)
            .unwrap_err()
            .to_string()
            .contains("Unsupported required"));
        ensure!(before == snapshot()?, "Rust changed {mode}");
        ensure!(Command::new(&python)
            .arg(&fixture)
            .arg("reject-feature")
            .arg(&database)
            .arg(&keyfile)
            .status()?
            .success());
        ensure!(before == snapshot()?, "Python changed {mode}");
    }
    run("preflight")?;
    let original = fs::read(&path)?;
    let db = protected_db::open(&path, &key)?;
    db.execute("DELETE FROM settings WHERE name='required_features'", [])?;
    drop(db);
    let baseline = fs::read(&path)?;
    drop(protected_db::open(&path, &key)?);
    run("legacy-baseline")?;
    ensure!(fs::read(&path)? == baseline);
    run("denied-with-invite")?;
    ensure!(protected_db::open(&path, &key).is_err());
    run("reject-preflight")?;

    for sql in [
        "INSERT INTO archives VALUES ('owner',x'2f', 'a',x'61',x'62',x'63',0,0,'test',x'64')",
        r#"INSERT INTO folders VALUES ('__master__','{"id":"__master__","key":"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","format":"B","name":"test","path":null}')"#,
        r#"INSERT INTO folders VALUES ('bad','{"id":"bad","key":"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","format":"B","name":"test","service":true,"path":null}')"#,
        r#"INSERT INTO folders SELECT 'one','{"id":"one","key":"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","format":"B","name":"test","path":null}' UNION ALL SELECT 'two','{"id":"two","key":"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","format":"B","name":"test","path":null}'"#,
        "INSERT INTO files VALUES ('owner', x'61',x'ff',NULL,NULL)",
        "INSERT INTO partial_files VALUES ('owner',x'61',x'6465',x'6465',NULL)",
        "DROP TABLE transfer_jobs",
        "ALTER TABLE partial_files DROP COLUMN baseline",
        "DROP TABLE partial_stage_progress",
        "ALTER TABLE partial_stage_progress RENAME COLUMN folder TO wrong_folder",
        "ALTER TABLE partial_stage_progress RENAME COLUMN path TO wrong_path",
        "ALTER TABLE partial_stage_progress RENAME COLUMN signature TO wrong_signature",
        "ALTER TABLE partial_stage_progress RENAME COLUMN piece TO wrong_piece",
        "ALTER TABLE partial_stage_progress RENAME COLUMN length TO wrong_length",
        r#"UPDATE settings SET value='["future-v2"]' WHERE name='required_features'"#,
        "UPDATE settings SET value='{}' WHERE name='required_features'",
        "UPDATE advanced_shares SET data=CAST('d8:protocol8:advanced7:versioni1ee' AS BLOB)",
        "UPDATE advanced_shares SET data=CAST('d10:descriptor1:x' || substr(data,2) AS BLOB)",
        "INSERT INTO object_refs VALUES ('owner',1,x'',x'61',CAST('d7:versioni2ee' AS BLOB))",
        "UPDATE folders SET config=json_set(config,'$.format','advanced-pq')",
        "UPDATE folders SET config=json_set(config,'$.selected',json('[\"FF\"]'))",
        "UPDATE folders SET config=json_set(config,'$.excluded',json('[\"612f2e2e\"]'))",
        "UPDATE folders SET config=json_set(config,'$.selected',null)",
        "UPDATE folders SET config=json_set(config,'$.excluded',json('[1]'))",
        "UPDATE transfer_jobs SET data=json_set(data,'$.state',7)",
        "UPDATE transfer_jobs SET data=json_set(data,'$.expiration','123')",
        "UPDATE transfer_jobs SET data=json_set(data,'$.ttl',-1)",
        "UPDATE transfer_jobs SET data=json_set(data,'$.finish_time',null)",
        "UPDATE transfer_jobs SET data=json_set(data,'$.total_size',-1)",
        "UPDATE transfer_jobs SET data=json_set(data,'$.relay',1)",
        "UPDATE transfer_jobs SET data=json_set(data,'$.hosts','localhost:1234')",
        "UPDATE transfer_jobs SET data=json_set(data,'$.sources',json('[{}]'))",
        "UPDATE transfer_jobs SET data=json_set(data,'$.delivered_files',json('[{}]'))",
    ] {
        fs::write(&path, &original)?;
        let db = protected_db::open(&path, &key)?;
        db.execute(sql, [])?;
        drop(db);
        let before = fs::read(&path)?;
        ensure!(protected_db::open(&path, &key).is_err(), "accepted {sql}");
        ensure!(fs::read(&path)? == before, "modified after {sql}");
        run("reject-preflight").with_context(|| format!("Python accepted {sql}"))?;
    }
    Ok(())
}

#[test]
fn durable_publish_rejects_symlink_for_store_root() -> Result<()> {
    use rustle_sync::protected_object::{seal_durable, Purpose};
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("objects");
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    std::os::unix::fs::symlink(&outside, &root)?;
    let key = VolumeKey::generate()?;
    assert!(seal_durable(&b"first"[..], &root, &key, Purpose::Partial, &[3; 32], 5).is_err());
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

#[test]
fn shared_protected_selection_path_vectors() -> Result<()> {
    use rustle_sync::protected_selection::{
        decode_selection_path, encode_selection_path, read_selection,
    };
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../resources/vectors/protected-selection-paths.json"
    ))?;
    for vector in vectors["valid"].as_array().unwrap() {
        let raw: Vec<u8> = serde_json::from_value(vector["bytes"].clone())?;
        let text = vector["stored"].as_str().unwrap();
        assert_eq!(encode_selection_path(&raw)?, text);
        assert_eq!(decode_selection_path(text)?, raw);
    }
    for value in vectors["invalid"].as_array().unwrap() {
        assert!(decode_selection_path(value.as_str().unwrap()).is_err());
    }
    for value in vectors["invalid_arrays"].as_array().unwrap() {
        assert!(read_selection(&serde_json::json!({"selected": value}), "selected").is_err());
    }
    assert!(read_selection(&serde_json::json!({}), "excluded")?.is_empty());
    Ok(())
}
