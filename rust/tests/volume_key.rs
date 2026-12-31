// SPDX-License-Identifier: MPL-2.0
#![cfg(unix)]

use anyhow::Result;
use rustle_sync::volume_key::VolumeKey;
use serde_json::Value;

fn fixture() -> Result<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../resources/vectors/volume-key-v1.json"
    ))?)
}

fn value(data: &Value, name: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(
        data[name].as_str().expect("invalid test vector"),
    )?)
}

fn credential(data: &Value, role: &str) -> Result<[u8; 32]> {
    value(data, role)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid synthetic credential width"))
}

#[test]
fn shared_unlock_vector_and_roles() -> Result<()> {
    let data = fixture()?;
    let header = value(&data, "header")?;
    for (role, recovery) in [("primary", false), ("recovery", true)] {
        let key = VolumeKey::unlock(&header, &credential(&data, role)?, recovery)?;
        assert_eq!(key.volume_id.as_slice(), value(&data, "volume_id")?);
        assert_eq!(key.database_key()?.as_slice(), value(&data, "database")?);
        assert_eq!(key.files_key()?.as_slice(), value(&data, "files")?);
    }
    assert!(VolumeKey::unlock(&header, &credential(&data, "recovery")?, false).is_err());
    Ok(())
}

#[test]
fn rewrap_has_fresh_nonce_and_old_key_cannot_open() -> Result<()> {
    let data = fixture()?;
    let primary = credential(&data, "primary")?;
    let recovery = credential(&data, "recovery")?;
    let key = VolumeKey::unlock(&value(&data, "header")?, &primary, false)?;
    let rotated = key.wrap(&recovery, None)?;
    assert_ne!(rotated, key.wrap(&recovery, None)?);
    assert!(VolumeKey::unlock(&rotated, &primary, false).is_err());
    assert!(VolumeKey::unlock(&rotated, &recovery, true).is_err());
    let opened = VolumeKey::unlock(&rotated, &recovery, false)?;
    assert_eq!(opened.database_key()?.as_slice(), value(&data, "database")?);
    assert_eq!(opened.files_key()?.as_slice(), value(&data, "files")?);
    assert!(key.wrap(&primary, Some(&primary)).is_err());
    Ok(())
}

#[test]
fn reject_tampering_and_noncanonical_headers() -> Result<()> {
    let data = fixture()?;
    let primary = credential(&data, "primary")?;
    let header = value(&data, "header")?;
    let mut spliced = header[..87].to_vec();
    spliced[9] = 1;
    assert!(VolumeKey::unlock(&spliced, &primary, false).is_err());
    let mut trailing_bytes = header.clone();
    trailing_bytes.push(0);
    assert!(VolumeKey::unlock(&trailing_bytes, &primary, false).is_err());
    assert!(VolumeKey::unlock(&header[..header.len() - 1], &primary, false).is_err());
    for index in [0, 7, 8, 10, 26, 27, 39, 86, 87] {
        let mut changed = header.clone();
        changed[index] ^= 1;
        assert!(VolumeKey::unlock(&changed, &primary, false).is_err());
    }
    let mut changed = header;
    *changed.last_mut().unwrap() ^= 1;
    assert!(VolumeKey::unlock(&changed, &credential(&data, "recovery")?, true).is_err());
    Ok(())
}
