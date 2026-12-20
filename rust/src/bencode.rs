// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;

use anyhow::{bail, ensure, Context, Result};

pub(crate) const MAX_RECORD: usize = 16 * 1024 * 1024;
const MAX_DECODED_NODES: usize = 256 * 1024;
pub(crate) type Dict = BTreeMap<Vec<u8>, Value>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Dict),
}

impl Value {
    pub(crate) fn map(&self) -> Result<&Dict> {
        match self {
            Self::Dict(value) => Ok(value),
            _ => bail!("expected dictionary"),
        }
    }

    pub(crate) fn list(&self) -> Result<&[Value]> {
        match self {
            Self::List(value) => Ok(value),
            _ => bail!("expected list"),
        }
    }

    pub(crate) fn bytes(&self) -> Result<&[u8]> {
        match self {
            Self::Bytes(value) => Ok(value),
            _ => bail!("expected bytes"),
        }
    }

    pub(crate) fn int(&self) -> Result<i64> {
        match self {
            Self::Int(value) => Ok(*value),
            _ => bail!("expected integer"),
        }
    }

    pub(crate) fn size(&self) -> Result<usize> {
        self.int()?.try_into().context("invalid size")
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        self.map().ok()?.get(key.as_bytes())
    }

    pub(crate) fn field(&self, key: &str) -> Result<&Self> {
        self.get(key)
            .with_context(|| format!("missing field {key}"))
    }

    pub(crate) fn put(&mut self, key: &str, value: Self) {
        let Self::Dict(fields) = self else {
            unreachable!("put requires a dictionary")
        };
        fields.insert(key.as_bytes().to_vec(), value);
    }

    pub(crate) fn num(&self, key: &str) -> Result<i64> {
        self.field(key)?.int()
    }

    pub(crate) fn data(&self, key: &str) -> Result<&[u8]> {
        self.field(key)?.bytes()
    }

    pub(crate) fn number_or(&self, key: &str, fallback: i64) -> Result<i64> {
        self.get(key).map_or(Ok(fallback), Self::int)
    }
}

pub(crate) fn bytes(value: impl AsRef<[u8]>) -> Value {
    Value::Bytes(value.as_ref().to_vec())
}

pub(crate) fn int(value: usize) -> Value {
    Value::Int(value.try_into().expect("size must fit i64"))
}

pub(crate) fn dict<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Dict(
        fields
            .into_iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v))
            .collect(),
    )
}

pub(crate) fn encode(value: &Value) -> Vec<u8> {
    fn append_bytes(value: &[u8], output: &mut Vec<u8>) {
        output.extend(value.len().to_string().as_bytes());
        output.push(b':');
        output.extend(value);
    }

    fn append(value: &Value, output: &mut Vec<u8>) {
        match value {
            Value::Int(value) => output.extend(format!("i{value}e").as_bytes()),
            Value::Bytes(value) => append_bytes(value, output),
            Value::List(items) => {
                output.push(b'l');
                for item in items {
                    append(item, output);
                }
                output.push(b'e');
            }
            Value::Dict(fields) => {
                output.push(b'd');
                for (key, item) in fields {
                    append_bytes(key, output);
                    append(item, output);
                }
                output.push(b'e');
            }
        }
    }

    let mut output = Vec::new();
    append(value, &mut output);
    output
}

pub(crate) fn decode_prefix(input: &mut &[u8]) -> Result<Value> {
    decode_prefix_with_limit(input, MAX_DECODED_NODES, false)
}

fn decode_prefix_with_limit(
    input: &mut &[u8],
    mut nodes: usize,
    strict_numbers: bool,
) -> Result<Value> {
    fn token<'a>(input: &mut &'a [u8], delimiter: u8, max: usize) -> Result<&'a str> {
        let end = input
            .iter()
            .take(max)
            .position(|&byte| byte == delimiter)
            .context("missing bencode delimiter")?;
        let value = std::str::from_utf8(&input[..end])?;
        *input = &input[end + 1..];
        Ok(value)
    }

    fn parse(
        input: &mut &[u8],
        depth: usize,
        nodes: &mut usize,
        strict_numbers: bool,
    ) -> Result<Value> {
        ensure!(
            depth <= if strict_numbers { 32 } else { 40 },
            "bencode nesting exceeds limit"
        );
        *nodes = nodes
            .checked_sub(1)
            .context("bencode node limit exceeded")?;
        match input.first().copied().context("truncated bencode value")? {
            b'i' => {
                *input = &input[1..];
                let digits = token(input, b'e', 21)?;
                let value: i64 = digits.parse()?;
                ensure!(
                    !strict_numbers || digits == value.to_string(),
                    "invalid bencode integer"
                );
                Ok(Value::Int(value))
            }
            b'l' => {
                *input = &input[1..];
                let mut items = Vec::new();
                while input.first() != Some(&b'e') {
                    items.push(parse(input, depth + 1, nodes, strict_numbers)?);
                }
                *input = &input[1..];
                Ok(Value::List(items))
            }
            b'd' => {
                *input = &input[1..];
                let mut fields = Dict::new();
                while input.first() != Some(&b'e') {
                    ensure!(
                        input.first().is_some_and(u8::is_ascii_digit),
                        "invalid dictionary key"
                    );
                    let Value::Bytes(key) = parse(input, depth + 1, nodes, strict_numbers)? else {
                        unreachable!()
                    };
                    let value = parse(input, depth + 1, nodes, strict_numbers)?;
                    ensure!(
                        fields.insert(key, value).is_none(),
                        "duplicate dictionary key"
                    );
                }
                *input = &input[1..];
                Ok(Value::Dict(fields))
            }
            b'0'..=b'9' => {
                let digits = token(input, b':', 12)?;
                let size = digits.parse::<usize>()?;
                ensure!(
                    !strict_numbers || digits == size.to_string(),
                    "invalid bencode byte string length"
                );
                let (value, rest) = input
                    .split_at_checked(size)
                    .context("truncated byte string")?;
                *input = rest;
                Ok(bytes(value))
            }
            _ => bail!("invalid bencode tag"),
        }
    }

    parse(input, 0, &mut nodes, strict_numbers)
}

pub(crate) fn decode(mut input: &[u8]) -> Result<Value> {
    let value = decode_prefix(&mut input)?;
    ensure!(input.is_empty(), "trailing bencode data");
    Ok(value)
}

/// Strict numeric syntax for negotiated protocol extensions. Dictionary order
/// remains significant to transcript hashing and is not normalized here.
#[allow(dead_code)]
pub(crate) fn decode_strict_numbers(mut input: &[u8]) -> Result<Value> {
    let value = decode_prefix_with_limit(&mut input, MAX_DECODED_NODES, true)?;
    ensure!(input.is_empty(), "trailing bencode data");
    Ok(value)
}

pub(crate) fn frame(value: &Value) -> Result<Vec<u8>> {
    let payload = encode(value);
    ensure!(payload.len() <= MAX_RECORD, "record exceeds wire limit");
    Ok([&(payload.len() as u32).to_be_bytes()[..], &payload].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_keys_and_binary_values() {
        let value = dict([("z", bytes([0xff])), ("a", Value::List(vec![int(5)]))]);
        assert_eq!(encode(&value), b"d1:ali5ee1:z1:\xffe");
        assert_eq!(decode(&encode(&value)).unwrap(), value);
    }

    #[test]
    fn decoded_budget_counts_dictionary_keys_and_nested_values() {
        let value = dict([("list", Value::List(vec![int(7)]))]);
        let encoded = encode(&value);
        assert_eq!(
            decode_prefix_with_limit(&mut encoded.as_slice(), 4, false).unwrap(),
            value
        );
        assert!(decode_prefix_with_limit(&mut encoded.as_slice(), 3, false).is_err());
    }

    #[test]
    fn rejects_duplicates_and_trailing_data() {
        assert!(decode(b"d1:ai1e1:ai2ee").is_err());
        assert!(decode(b"0:e").is_err());
    }
}
