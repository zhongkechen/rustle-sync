// SPDX-License-Identifier: MPL-2.0

//! Standard My Devices metadata byte codec. Not wired into the daemon yet.
//!
//! These records are meaningful only within the authenticated identity service
//! share. A group ID is opaque; it is not a share digest or a local ID allocation
//! rule. Decoding a removal record never authorizes a registration or disk change.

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
    ident: i64,
    create_time: i64,
    name: Vec<u8>,
    secret: Vec<u8>,
    removed: bool,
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
    ident: i64,
    added: bool,
    mode: i64,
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
}
