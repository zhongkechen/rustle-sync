// SPDX-License-Identifier: MPL-2.0
//! ADR 0001 protected selection path encoding; not the live daemon codec.

use anyhow::{ensure, Context, Result};
use serde_json::Value;

pub fn encode_selection_path(path: &[u8]) -> Result<String> {
    let parts: Vec<_> = path.split(|byte| *byte == b'/').collect();
    ensure!(
        (1..=32).contains(&parts.len())
            && parts.iter().all(|part| crate::folder::visible_name(part)),
        "Invalid protected selection path"
    );
    Ok(hex::encode(path))
}

pub fn decode_selection_path(value: &str) -> Result<Vec<u8>> {
    ensure!(
        !value.is_empty()
            && value.len() % 2 == 0
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Invalid protected selection encoding"
    );
    let bytes = hex::decode(value)?;
    encode_selection_path(&bytes)?;
    Ok(bytes)
}

pub fn read_selection(config: &Value, field: &str) -> Result<Vec<Vec<u8>>> {
    match config.get(field) {
        None => Ok(Vec::new()),
        Some(values) => values
            .as_array()
            .context("Invalid protected selection array")?
            .iter()
            .map(|value| {
                decode_selection_path(
                    value
                        .as_str()
                        .context("Invalid protected selection encoding")?,
                )
            })
            .collect(),
    }
}
