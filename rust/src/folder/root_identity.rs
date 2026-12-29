// SPDX-License-Identifier: MPL-2.0

//! Bind a share to its local filesystem, not merely its mountpoint.
use std::fs::File;
use std::os::unix::fs::MetadataExt;

use anyhow::{ensure, Context, Result};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RootIdentity {
    pub pair: [u64; 2],
    pub volume_uuid: Option<[u8; 16]>,
}

impl RootIdentity {
    pub fn observe(directory: &File) -> Result<Self> {
        let status = directory.metadata()?;
        ensure!(status.is_dir(), "share root is not a directory");
        Ok(Self {
            pair: [status.dev(), status.ino()],
            volume_uuid: apfs_volume_uuid(directory),
        })
    }

    pub fn from_config(config: Option<&Value>) -> Result<Option<Self>> {
        let Some(config) = config else {
            return Ok(None);
        };
        let Some(pair) = config.get("root_identity") else {
            ensure!(
                config.get("root_volume_uuid").is_none(),
                "orphan root volume UUID"
            );
            return Ok(None);
        };
        let pair = serde_json::from_value(pair.clone())?;
        let volume_uuid = config
            .get("root_volume_uuid")
            .map(|raw| {
                let text = raw.as_str().context("invalid root volume UUID")?;
                ensure!(
                    text.len() == 32
                        && text
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "invalid root volume UUID"
                );
                let mut uuid = [0; 16];
                hex::decode_to_slice(text, &mut uuid)?;
                ensure!(uuid != [0; 16], "invalid root volume UUID");
                Ok::<_, anyhow::Error>(uuid)
            })
            .transpose()?;
        Ok(Some(Self { pair, volume_uuid }))
    }

    /// Only a previously verified stable volume may tolerate st_dev changing.
    /// A legacy pair must match exactly before its UUID can be backfilled.
    pub fn accepts(self, current: Self) -> bool {
        match self.volume_uuid {
            Some(uuid) => current.volume_uuid == Some(uuid) && self.pair[1] == current.pair[1],
            None => self.pair == current.pair,
        }
    }

    pub fn renumbering(self, current: Self) -> Option<(u64, u64)> {
        (self.volume_uuid.is_some() && self.accepts(current) && self.pair[0] != current.pair[0])
            .then_some((self.pair[0], current.pair[0]))
    }
}

#[cfg(target_os = "macos")]
fn apfs_volume_uuid(directory: &File) -> Option<[u8; 16]> {
    use std::os::fd::AsRawFd;

    let mut attrs = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_RETURNED_ATTRS,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID | ATTR_VOL_FSTYPENAME,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut buffer = [0u8; 256];
    // Query the filesystem containing this *opened* directory. No path
    // resolution between the inode observation and the volume lookup.
    let result = unsafe {
        libc::fgetattrlist(
            directory.as_raw_fd(),
            (&mut attrs as *mut libc::attrlist).cast(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::FSOPT_REPORT_FULLSIZE,
        )
    };
    if result != 0 {
        return None;
    }
    parse_volume_attributes(&buffer)
}

#[cfg(not(target_os = "macos"))]
fn apfs_volume_uuid(_: &File) -> Option<[u8; 16]> {
    None
}

// sys/attr.h: volume UUID followed by variable-length filesystem type name.
// Read the returned-attribute bitmap before interpreting fixed fields.
#[cfg(any(target_os = "macos", test))]
const ATTR_VOL_FSTYPENAME: u32 = 0x0010_0000;
#[cfg(any(target_os = "macos", test))]
fn parse_volume_attributes(buffer: &[u8]) -> Option<[u8; 16]> {
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_VOL_UUID: u32 = 0x0004_0000;
    if buffer.len() < 48 {
        return None;
    }
    let word = |offset: usize| u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap());
    let length = usize::try_from(word(0)).ok()?;
    if !(48..=buffer.len()).contains(&length)
        || word(4) & ATTR_CMN_RETURNED_ATTRS == 0
        || word(8) & (ATTR_VOL_UUID | ATTR_VOL_FSTYPENAME) != ATTR_VOL_UUID | ATTR_VOL_FSTYPENAME
    {
        return None;
    }
    let uuid: [u8; 16] = buffer[24..40].try_into().ok()?;
    // attrreference_t offsets are relative to the reference itself at 40.
    let name = 40usize
        .checked_add(usize::try_from(i32::from_ne_bytes(buffer[40..44].try_into().ok()?)).ok()?)?;
    let end = name.checked_add(usize::try_from(word(44)).ok()?)?;
    if uuid == [0; 16] || name < 48 || end > length || &buffer[name..end] != b"apfs\0" {
        return None;
    }
    Some(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn root_continuity_requires_stable_volume_and_directory() -> Result<()> {
        let before = RootIdentity {
            pair: [10, 123],
            volume_uuid: Some([1; 16]),
        };
        let current = RootIdentity {
            pair: [20, 123],
            volume_uuid: Some([1; 16]),
        };
        assert!(before.accepts(current));
        assert_ne!(before, current); // During a scan, still require exact identity.
        assert!(!before.accepts(RootIdentity {
            volume_uuid: Some([2; 16]),
            ..current
        }));
        assert!(!before.accepts(RootIdentity {
            volume_uuid: None,
            ..current
        }));
        assert!(!before.accepts(RootIdentity {
            pair: [10, 123],
            volume_uuid: Some([2; 16])
        }));
        assert!(!before.accepts(RootIdentity {
            pair: [20, 124],
            ..current
        }));
        let legacy = RootIdentity {
            volume_uuid: None,
            ..before
        };
        assert!(!legacy.accepts(current));
        assert!(legacy.accepts(before));
        assert_eq!(
            RootIdentity::from_config(Some(
                &json!({"root_identity": [10, 123], "root_volume_uuid": "01".repeat(16)})
            ))?,
            Some(before)
        );
        assert_eq!(
            RootIdentity::from_config(Some(&json!({"root_identity": [10, 123]})))?,
            Some(legacy)
        );
        for invalid in [
            json!({"root_volume_uuid": "01".repeat(16)}),
            json!({"root_identity": [10, 123], "root_volume_uuid": "00".repeat(16)}),
            json!({"root_identity": [10, 123], "root_volume_uuid": null}),
        ] {
            assert!(RootIdentity::from_config(Some(&invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn volume_attributes_require_valid_nonzero_uuid_and_apfs_type() {
        let mut buffer = [0; 256];
        let words = [
            (0, 56u32),
            (4, 0x8000_0000),
            (8, 0x0014_0000),
            (40, 8),
            (44, 5),
        ];
        for (offset, value) in words {
            buffer[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        buffer[24..40].fill(3);
        buffer[48..53].copy_from_slice(b"apfs\0");
        assert_eq!(parse_volume_attributes(&buffer), Some([3; 16]));
        let mut invalid = buffer;
        invalid[48..53].copy_from_slice(b"nfsx\0");
        assert_eq!(parse_volume_attributes(&invalid), None);
        let mut invalid = buffer;
        invalid[24..40].fill(0);
        assert_eq!(parse_volume_attributes(&invalid), None);
        let mut invalid = buffer;
        invalid[8..12].copy_from_slice(&ATTR_VOL_FSTYPENAME.to_ne_bytes());
        assert_eq!(parse_volume_attributes(&invalid), None);
        let mut invalid = buffer;
        invalid[40..44].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(parse_volume_attributes(&invalid), None);
        assert_eq!(parse_volume_attributes(&buffer[..49]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_apfs_volume_uuid_is_stable_for_a_real_directory() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = File::open(tmp.path())?;
        let first = RootIdentity::observe(&root)?;
        // GitHub's macOS runner uses APFS for the system temporary directory.
        assert!(
            first.volume_uuid.is_some(),
            "temporary APFS volume UUID unavailable"
        );
        let child = tmp.path().join("child");
        std::fs::create_dir(&child)?;
        let second = RootIdentity::observe(&File::open(child)?)?;
        assert_eq!(first.volume_uuid, second.volume_uuid);
        assert_ne!(first.pair[1], second.pair[1]);
        Ok(())
    }
}
