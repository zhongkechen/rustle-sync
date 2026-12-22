// SPDX-License-Identifier: MPL-2.0

//! Standard My Devices metadata in the authenticated master directory.
//!
//! These records are meaningful only within the authenticated identity service
//! share. A group ID is opaque; it is not a share digest or a local ID allocation
//! rule. Decoding a removal record never authorizes a registration or disk change.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use crate::folder::OpenDirectory;
use anyhow::{ensure, Context, Result};
use data_encoding::BASE32_NOPAD;

use crate::bencode::{bytes, decode, dict, encode, Value};

const MAX_NATIVE_FOLDER_RECORD: usize = 65536;

/// Accept exactly the canonical signed 64-bit decimal path component.
fn native_folder_id(component: &str) -> Result<i64> {
    ensure!(
        !component.is_empty() && component.len() <= 20,
        "invalid linked group folder ID"
    );
    let ident = component
        .parse::<i64>()
        .context("invalid linked group folder ID")?;
    ensure!(
        ident.to_string() == component,
        "invalid linked group folder ID"
    );
    Ok(ident)
}

fn exact_fields(value: &Value, fields: &[&str]) -> Result<()> {
    let map = value.map()?;
    ensure!(
        map.len() == fields.len()
            && fields
                .iter()
                .all(|field| map.contains_key(field.as_bytes())),
        "unknown linked folder record shape"
    );
    Ok(())
}

fn record(data: &[u8], component: &str, fields: &[&str]) -> Result<Value> {
    let ident = native_folder_id(component)?;
    ensure!(
        !data.is_empty() && data.len() <= MAX_NATIVE_FOLDER_RECORD,
        "invalid linked folder record length"
    );
    let value = decode(data)?;
    exact_fields(&value, fields)?;
    ensure!(
        value.num("id")? == ident && encode(&value) == data,
        "noncanonical or inconsistent linked folder record"
    );
    Ok(value)
}

fn standard_secret(secret: &[u8]) -> Result<()> {
    let (kind, text) = secret.split_first().context("missing linked share key")?;
    let expected = match *kind {
        b'A' | b'B' | b'D' | b'F' => 20,
        b'E' => 36,
        b'G' | b'H' => 32,
        _ => anyhow::bail!("expected a standard linked share key"),
    };
    ensure!(
        text.len() == (expected * 8 + 4) / 5,
        "invalid linked share key length"
    );
    let decoded = BASE32_NOPAD
        .decode(text)
        .context("invalid linked share key")?;
    ensure!(
        decoded.len() == expected && BASE32_NOPAD.encode(&decoded).as_bytes() == text,
        "invalid or noncanonical linked share key"
    );
    Ok(())
}

/// Global folders/<id>/info.dat for a standard share. The name and creation
/// time are opaque metadata, not a validated local path or ordering rule.
/// Keep the validated key on a tombstone to bind it to the advertised share.
/// No Debug implementation: keys must not appear in diagnostics.
pub(super) struct NativeFolderRecord {
    pub(super) ident: i64,
    pub(super) create_time: i64,
    pub(super) name: Vec<u8>,
    pub(super) secret: Vec<u8>,
    pub(super) removed: bool,
}

impl NativeFolderRecord {
    pub(super) fn parse(component: &str, data: &[u8]) -> Result<Self> {
        let value = record(
            data,
            component,
            &["createTime", "id", "key", "name", "status"],
        )?;
        let key = value.field("key")?;
        exact_fields(key, &["secret"])?;
        let secret = key.data("secret")?;
        standard_secret(secret)?;
        let status = value.num("status")?;
        ensure!(matches!(status, 0 | 1), "unknown linked folder status");
        Ok(Self {
            ident: value.num("id")?,
            create_time: value.num("createTime")?,
            name: value.data("name")?.to_vec(),
            secret: secret.to_vec(),
            removed: status == 1,
        })
    }

    pub(super) fn to_bytes(&self) -> Result<Vec<u8>> {
        standard_secret(&self.secret)?;
        ensure!(
            self.name.len() <= MAX_NATIVE_FOLDER_RECORD,
            "invalid linked folder name length"
        );
        let value = dict([
            ("createTime", Value::Int(self.create_time)),
            ("id", Value::Int(self.ident)),
            ("key", dict([("secret", bytes(&self.secret))])),
            ("name", bytes(&self.name)),
            ("status", Value::Int(if self.removed { 1 } else { 0 })),
        ]);
        let data = encode(&value);
        Self::parse(&self.ident.to_string(), &data)?;
        Ok(data)
    }
}

/// devices/<peer>/folders/<id>. Observed mode values are 1 (selective) and
/// 2 (full), with added=0 indicating local removal, not a global tombstone.
pub(super) struct NativeDeviceFolderRecord {
    pub(super) ident: i64,
    pub(super) added: bool,
    pub(super) mode: i64,
}

impl NativeDeviceFolderRecord {
    pub(super) fn parse(component: &str, data: &[u8]) -> Result<Self> {
        let value = record(data, component, &["added", "id", "mode"])?;
        let added = value.num("added")?;
        let mode = value.num("mode")?;
        ensure!(
            matches!(added, 0 | 1) && matches!(mode, 1 | 2),
            "unknown linked device folder mode"
        );
        Ok(Self {
            ident: value.num("id")?,
            added: added == 1,
            mode,
        })
    }

    pub(super) fn to_bytes(&self) -> Result<Vec<u8>> {
        let data = encode(&dict([
            ("added", Value::Int(if self.added { 1 } else { 0 })),
            ("id", Value::Int(self.ident)),
            ("mode", Value::Int(self.mode)),
        ]));
        Self::parse(&self.ident.to_string(), &data)?;
        Ok(data)
    }
}

const MAX_NATIVE_FOLDER_INVENTORY: usize = 1024;

pub(super) type Inventory = BTreeMap<i64, (NativeFolderRecord, Option<NativeDeviceFolderRecord>)>;

fn missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
}

fn read_at(directory: &OpenDirectory, name: &[u8]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    directory
        .open_file(name)?
        .take((MAX_NATIVE_FOLDER_RECORD + 1) as u64)
        .read_to_end(&mut data)?;
    Ok(data)
}

/// Read the authenticated master inventory without mutating it. Group IDs
/// remain distinct even for identical share keys. Missing per-device records
/// are not removals and confer no authority to install a share.
pub(super) fn read_native_inventory(root: &OpenDirectory, peer: &str) -> Result<Inventory> {
    ensure!(
        peer.len() == 32
            && peer
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
        "invalid linked device ID"
    );
    let mut result = BTreeMap::new();
    let folders = match root.child(b"folders", false) {
        Ok(folders) => folders,
        Err(error) if missing(&error) => return Ok(result),
        Err(error) => return Err(error),
    };
    let names = folders.read_dir_bounded(MAX_NATIVE_FOLDER_INVENTORY)?;
    for name in names {
        let Ok(component) = std::str::from_utf8(&name) else {
            continue;
        };
        let Ok(ident) = native_folder_id(component) else {
            continue;
        };
        let directory = folders.child(&name, false)?;
        let record = NativeFolderRecord::parse(component, &read_at(&directory, b"info.dat")?)?;
        result.insert(ident, (record, None));
    }
    let modes = match root
        .child(b"devices", false)
        .and_then(|d| d.child(peer.as_bytes(), false))
        .and_then(|d| d.child(b"folders", false))
    {
        Ok(modes) => modes,
        Err(error) if missing(&error) => return Ok(result),
        Err(error) => return Err(error),
    };
    for (ident, (_, mode)) in &mut result {
        let component = ident.to_string();
        match read_at(&modes, component.as_bytes()) {
            Ok(data) => *mode = Some(NativeDeviceFolderRecord::parse(&component, &data)?),
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(result)
}

/// Publish a new global record without replacement, or update only this
/// device's mode on an existing matching global record.
pub(super) fn publish_native_record(
    root: &OpenDirectory,
    peer: &str,
    record: &NativeFolderRecord,
    device: &NativeDeviceFolderRecord,
    create: bool,
) -> Result<()> {
    ensure!(
        record.ident == device.ident && !record.removed,
        "invalid native publication"
    );
    ensure!(
        peer.len() == 32
            && peer
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
        "invalid native device ID"
    );
    let name = record.ident.to_string();
    let directory = root.child(b"folders", true)?.child(name.as_bytes(), true)?;
    match read_at(&directory, b"info.dat") {
        Ok(raw) => {
            let existing = NativeFolderRecord::parse(&name, &raw)?;
            ensure!(
                !existing.removed && existing.secret == record.secret,
                "conflicting linked global record"
            );
        }
        Err(error) if missing(&error) => {
            if !create {
                return Ok(());
            }
            let mut temporary = directory.create_temp(".rustle-sync-")?;
            temporary.write_all(&record.to_bytes()?)?;
            temporary.as_file().sync_all()?;
            temporary.persist_noclobber(&directory, b"info.dat")?;
        }
        Err(error) => return Err(error),
    }
    let modes = root
        .child(b"devices", true)?
        .child(peer.as_bytes(), true)?
        .child(b"folders", true)?;
    let wanted = device.to_bytes()?;
    match read_at(&modes, name.as_bytes()) {
        Ok(raw) => {
            NativeDeviceFolderRecord::parse(&name, &raw)?;
            if raw == wanted {
                return Ok(());
            }
        }
        Err(error) if missing(&error) => {}
        Err(error) => return Err(error),
    }
    modes.save(name.as_bytes(), &wanted)?;
    Ok(())
}

/// Replace only a matching, canonical global record with its tombstone.
pub(super) fn remove_native_record(
    root: &OpenDirectory,
    record: &NativeFolderRecord,
) -> Result<()> {
    let name = record.ident.to_string();
    let directory = root
        .child(b"folders", false)?
        .child(name.as_bytes(), false)?;
    let raw = read_at(&directory, b"info.dat")?;
    let mut current = NativeFolderRecord::parse(&name, &raw)?;
    ensure!(
        current.secret == record.secret,
        "conflicting linked global record"
    );
    if !current.removed {
        current.removed = true;
        directory.save(b"info.dat", &current.to_bytes()?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vector {
        label: String,
        kind: String,
        component: String,
        record_hex: String,
        valid: bool,
        flag: Option<bool>,
        mode: Option<i64>,
        create_time: Option<i64>,
        name_hex: Option<String>,
        key_kind: Option<String>,
    }

    #[test]
    fn native_folder_records_shared_vectors() -> Result<()> {
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("../native-master-records.json"))?;
        for vector in vectors {
            let data = hex::decode(&vector.record_hex)?;
            match vector.kind.as_str() {
                "global" => {
                    let parsed = NativeFolderRecord::parse(&vector.component, &data);
                    assert_eq!(parsed.is_ok(), vector.valid, "{}", vector.label);
                    if let Ok(record) = parsed {
                        assert_eq!(
                            record.ident.to_string(),
                            vector.component,
                            "{}",
                            vector.label
                        );
                        assert_eq!(Some(record.removed), vector.flag, "{}", vector.label);
                        assert_eq!(
                            Some(record.create_time),
                            vector.create_time,
                            "{}",
                            vector.label
                        );
                        assert_eq!(
                            Some(hex::encode(&record.name)),
                            vector.name_hex,
                            "{}",
                            vector.label
                        );
                        assert_eq!(
                            Some(char::from(record.secret[0]).to_string()),
                            vector.key_kind,
                            "{}",
                            vector.label
                        );
                        assert!(record.to_bytes()? == data, "{}", vector.label);
                    }
                }
                "device" => {
                    let parsed = NativeDeviceFolderRecord::parse(&vector.component, &data);
                    assert_eq!(parsed.is_ok(), vector.valid, "{}", vector.label);
                    if let Ok(record) = parsed {
                        assert_eq!(
                            record.ident.to_string(),
                            vector.component,
                            "{}",
                            vector.label
                        );
                        assert_eq!(Some(record.added), vector.flag, "{}", vector.label);
                        assert_eq!(Some(record.mode), vector.mode, "{}", vector.label);
                        assert!(record.to_bytes()? == data, "{}", vector.label);
                    }
                }
                _ => anyhow::bail!("unknown fixture record kind"),
            }
        }
        Ok(())
    }

    #[test]
    fn native_folder_records_are_bounded() {
        let overlong = vec![b'0'; MAX_NATIVE_FOLDER_RECORD + 1];
        assert!(NativeFolderRecord::parse("1", &overlong).is_err());
        assert!(NativeDeviceFolderRecord::parse("1", &overlong).is_err());
    }
    #[test]
    fn inventory_preserves_distinct_ids_and_local_removal() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path();
        let peer = "A".repeat(32);
        let modes = root.join("devices").join(&peer).join("folders");
        std::fs::create_dir_all(&modes)?;
        for ident in [-3, 4] {
            let directory = root.join("folders").join(ident.to_string());
            std::fs::create_dir_all(&directory)?;
            let record = NativeFolderRecord {
                ident,
                create_time: 1700000000,
                name: b"Shared".to_vec(),
                secret: vec![b'A'; 33],
                removed: false,
            };
            std::fs::write(directory.join("info.dat"), record.to_bytes()?)?;
        }
        std::fs::write(
            modes.join("-3"),
            NativeDeviceFolderRecord {
                ident: -3,
                added: false,
                mode: 2,
            }
            .to_bytes()?,
        )?;
        let directory = OpenDirectory::root(root)?;
        let records = read_native_inventory(&directory, &peer)?;
        assert_eq!(records.keys().copied().collect::<Vec<_>>(), vec![-3, 4]);
        assert!(!records[&-3].0.removed);
        assert!(!records[&-3].1.as_ref().unwrap().added);
        assert!(records[&4].1.is_none());
        let missing = root.join("folders/4/info.dat");
        std::fs::remove_file(&missing)?;
        assert!(read_native_inventory(&directory, &peer).is_err());
        std::os::unix::fs::symlink(root.join("folders/-3/info.dat"), missing)?;
        assert!(read_native_inventory(&directory, &peer).is_err());
        Ok(())
    }
    #[test]
    fn publication_preserves_global_and_local_removal() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = OpenDirectory::root(root.path())?;
        let peer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let record = NativeFolderRecord {
            ident: -3,
            create_time: 1700000000,
            name: b"Shared".to_vec(),
            secret: b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec(),
            removed: false,
        };
        let mut device = NativeDeviceFolderRecord {
            ident: -3,
            added: true,
            mode: 2,
        };
        publish_native_record(&root, peer, &record, &device, true)?;
        publish_native_record(&root, peer, &record, &device, false)?;
        device.added = false;
        publish_native_record(&root, peer, &record, &device, false)?;
        let rows = read_native_inventory(&root, peer)?;
        let (global, local) = &rows[&-3];
        assert!(!global.removed && !local.as_ref().unwrap().added);
        let conflict = NativeFolderRecord {
            ident: -3,
            create_time: 1700000000,
            name: b"Other".to_vec(),
            secret: b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_vec(),
            removed: false,
        };
        assert!(publish_native_record(&root, peer, &conflict, &device, false).is_err());
        assert_eq!(
            read_native_inventory(&root, peer)?[&-3].0.to_bytes()?,
            record.to_bytes()?
        );
        remove_native_record(&root, &record)?;
        remove_native_record(&root, &record)?;
        assert!(read_native_inventory(&root, peer)?[&-3].0.removed);
        assert!(publish_native_record(&root, peer, &record, &device, false).is_err());
        Ok(())
    }

    #[test]
    fn inventory_entry_limit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let folders = tmp.path().join("folders");
        std::fs::create_dir(&folders)?;
        for index in 0..=MAX_NATIVE_FOLDER_INVENTORY {
            std::fs::File::create(folders.join(format!("unknown-{index}")))?;
        }
        assert!(read_native_inventory(&OpenDirectory::root(tmp.path())?, &"A".repeat(32)).is_err());
        Ok(())
    }
}
