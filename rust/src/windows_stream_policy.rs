// SPDX-License-Identifier: MPL-2.0

//! Proposed, inactive opt-in mapping for user-owned NTFS named data streams.

const NATIVE_PREFIX: &[u8] = b"rustle.user.";
const WIRE_PREFIX: &[u8] = b"user.rustle.ntfs.";
const MAX_SUFFIX: usize = 96;
const MAX_STREAM_VALUE: u64 = 65536;

fn ascii_slug_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn suffix<'a>(name: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let suffix = name.strip_prefix(prefix)?;
    if !(1..=MAX_SUFFIX).contains(&suffix.len())
        || !ascii_slug_byte(*suffix.first()?)
        || !ascii_slug_byte(*suffix.last()?)
        || !suffix
            .iter()
            .all(|&byte| ascii_slug_byte(byte) || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(suffix)
}

/// One canonical stream name, not Windows path syntax.
pub(crate) fn stream_to_attribute(name: &[u8]) -> Option<Vec<u8>> {
    Some([WIRE_PREFIX, suffix(name, NATIVE_PREFIX)?].concat())
}

pub(crate) fn attribute_to_stream(name: &[u8]) -> Option<Vec<u8>> {
    Some([NATIVE_PREFIX, suffix(name, WIRE_PREFIX)?].concat())
}

/// One canonical stream enumeration record (not the default unnamed stream).
pub(crate) fn stream_record_to_attribute(record: &[u8]) -> Option<Vec<u8>> {
    stream_to_attribute(record.strip_prefix(b":")?.strip_suffix(b":$DATA")?)
}

/// Existing nonempty xattr value limit. A rejected size is not proof of absence.
pub(crate) fn transferable_size(size: u64) -> bool {
    (1..=MAX_STREAM_VALUE).contains(&size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(raw: &str) -> Vec<u8> {
        assert_eq!(raw.len() % 2, 0);
        (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn shared_name_vectors() {
        let mut count = 0;
        for line in include_str!("windows-stream-policy.tsv").lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 3);
            let name = hex(fields[1]);
            let expected = if fields[2] == "-" {
                None
            } else {
                Some(hex(fields[2]))
            };
            let actual = match fields[0] {
                "native" => stream_to_attribute(&name),
                "wire" => attribute_to_stream(&name),
                "record" => stream_record_to_attribute(&name),
                _ => panic!("unknown vector type"),
            };
            assert_eq!(actual, expected, "{line}");
            if let Some(expected) = expected {
                match fields[0] {
                    "native" => assert_eq!(attribute_to_stream(&expected), Some(name)),
                    "wire" => assert_eq!(stream_to_attribute(&expected), Some(name)),
                    _ => {}
                }
            }
            count += 1;
        }
        assert!(count >= 40);
    }

    #[test]
    fn size_contract() {
        for (size, allowed) in [
            (0, false),
            (1, true),
            (65535, true),
            (65536, true),
            (65537, false),
            (u64::MAX, false),
        ] {
            assert_eq!(transferable_size(size), allowed);
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn native_named_data_stream_is_not_an_ordinary_path() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rustle-ads-test-{}-{stamp}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct RemoveDir(std::path::PathBuf);
        impl Drop for RemoveDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = RemoveDir(root.clone());
        let base = root.join("ordinary.dat");
        fs::write(&base, b"ordinary file").unwrap();
        let attr = stream_to_attribute(b"rustle.user.label").unwrap();
        let name = String::from_utf8(attribute_to_stream(&attr).unwrap()).unwrap();
        // Disposable test-only path: production must use checked handles.
        let stream = std::path::PathBuf::from(format!("{}:{name}:$DATA", base.display()));
        fs::write(&stream, b"first").unwrap();
        assert_eq!(fs::read(&stream).unwrap(), b"first");
        fs::write(&stream, b"second").unwrap();
        assert_eq!(fs::read(&stream).unwrap(), b"second");
        assert_eq!(fs::read(&base).unwrap(), b"ordinary file");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_file(&stream).unwrap();
        assert!(fs::read(&stream).is_err());
        assert_eq!(fs::read(&base).unwrap(), b"ordinary file");
    }
}
