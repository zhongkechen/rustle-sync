// SPDX-License-Identifier: MPL-2.0

//! Bind a share to its local filesystem, not merely its mountpoint.
use rustix::fs::{self, AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;

use anyhow::{ensure, Context, Result};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RootIdentity {
    pub pair: [u64; 2],
    pub volume_uuid: Option<[u8; 16]>,
    pub marker: Option<[u8; 32]>,
    pub subvolume: Option<[u8; 24]>,
}

impl RootIdentity {
    pub fn observe(directory: &File) -> Result<Self> {
        let status = directory.metadata()?;
        ensure!(status.is_dir(), "share root is not a directory");
        let (volume_uuid, subvolume) = volume_identity(directory);
        let marker = read_marker(directory)?.map(|raw| Sha256::digest(raw).into());
        Ok(Self {
            pair: [status.dev(), status.ino()],
            volume_uuid,
            marker,
            subvolume,
        })
    }

    pub fn from_config(config: Option<&Value>) -> Result<Option<Self>> {
        let Some(config) = config else {
            return Ok(None);
        };
        let Some(pair) = config.get("root_identity") else {
            ensure!(
                ["root_volume_uuid", "root_id_hash", "root_subvolume"]
                    .iter()
                    .all(|field| config.get(field).is_none()),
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
        let marker = hex_field::<32>(config, "root_id_hash")?;
        let subvolume = hex_field::<24>(config, "root_subvolume")?;
        ensure!(
            subvolume.is_none_or(|id| volume_uuid.is_some() && valid_subvolume(&id)),
            "invalid root subvolume"
        );
        Ok(Some(Self {
            pair,
            volume_uuid,
            marker,
            subvolume,
        }))
    }

    /// Only a previously verified stable volume may tolerate st_dev changing.
    /// A legacy pair must match exactly before its UUID can be backfilled.
    pub fn accepts(self, current: Self) -> bool {
        if self.marker.is_some() && self.marker != current.marker {
            return false;
        }
        if self.volume_uuid.is_some()
            && (self.volume_uuid != current.volume_uuid || self.subvolume != current.subvolume)
        {
            return false;
        }
        self.pair == current.pair
            || (self.marker.is_some()
                && self.volume_uuid.is_some()
                && self.pair[1] == current.pair[1])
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

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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

fn hex_field<const N: usize>(config: &Value, field: &str) -> Result<Option<[u8; N]>> {
    config
        .get(field)
        .map(|value| {
            let text = value.as_str().context("invalid root identity extension")?;
            ensure!(
                text.len() == 2 * N
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid root identity extension"
            );
            let mut bytes = [0; N];
            hex::decode_to_slice(text, &mut bytes)?;
            Ok(bytes)
        })
        .transpose()
}

fn valid_subvolume(id: &[u8; 24]) -> bool {
    let tree = u64::from_le_bytes(id[..8].try_into().unwrap());
    tree != 0
}

#[cfg(target_os = "linux")]
fn btrfs_statx_subvolume(fd: libc::c_int) -> Option<[u8; 24]> {
    const STATX_SUBVOL: u32 = 0x0000_8000;
    const AT_EMPTY_PATH: libc::c_int = 0x1000;
    let mut stx = [0u8; 256];
    let rc = unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            AT_EMPTY_PATH,
            STATX_SUBVOL,
            stx.as_mut_ptr().cast(),
        )
    };
    if rc != 0 {
        return None;
    }
    let mask = u32::from_ne_bytes(stx[0..4].try_into().unwrap());
    if mask & STATX_SUBVOL == 0 {
        return None;
    }
    let tree = u64::from_ne_bytes(stx[160..168].try_into().unwrap());
    if tree == 0 {
        return None;
    }
    let mut id = [0u8; 24];
    id[..8].copy_from_slice(&tree.to_le_bytes());
    Some(id)
}

#[cfg(target_os = "linux")]
fn volume_identity(directory: &File) -> (Option<[u8; 16]>, Option<[u8; 24]>) {
    use std::os::fd::AsRawFd;
    // Linux architectures using the asm-generic ioctl encoding.
    if !cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )) {
        return (None, None);
    }
    let mut status: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut status) } != 0 {
        return (None, None);
    }
    let fd = directory.as_raw_fd();
    match status.f_type as u32 {
        0xef53 | 0x58465342 => {
            // ext family, XFS; FS_IOC_GETFSUUID
            let mut raw = [0u8; 17];
            if unsafe { libc::ioctl(fd, 0x80111500 as libc::Ioctl, raw.as_mut_ptr()) } != 0 {
                if status.f_type as u32 == 0x58465342 {
                    if !cfg!(target_pointer_width = "64") {
                        return (None, None);
                    }
                    // XFS_IOC_FSGEOMETRY_V1 (64-bit layout): UUID at offset 64.
                    let mut geometry = [0u8; 112];
                    if unsafe { libc::ioctl(fd, 0x80705864 as libc::Ioctl, geometry.as_mut_ptr()) }
                        != 0
                    {
                        return (None, None);
                    }
                    let uuid: [u8; 16] = geometry[64..80].try_into().unwrap();
                    return ((uuid != [0; 16]).then_some(uuid), None);
                }
                // Earlier ext4 ABI: fsu_len, fsu_flags, flexible UUID bytes.
                let mut legacy = [0u8; 24];
                legacy[..4].copy_from_slice(&16u32.to_ne_bytes());
                if unsafe { libc::ioctl(fd, 0x8008662c as libc::Ioctl, legacy.as_mut_ptr()) } != 0
                    || legacy[..4] != 16u32.to_ne_bytes()
                    || legacy[4..8] != [0; 4]
                {
                    return (None, None);
                }
                let uuid: [u8; 16] = legacy[8..].try_into().unwrap();
                return ((uuid != [0; 16]).then_some(uuid), None);
            }
            if raw[0] != 16 {
                return (None, None);
            }
            let uuid: [u8; 16] = raw[1..].try_into().unwrap();
            ((uuid != [0; 16]).then_some(uuid), None)
        }
        0x9123683e if cfg!(target_pointer_width = "64") => {
            // Btrfs: FS_INFO for the filesystem UUID, then GET_SUBVOL_INFO
            // (privileged) with unprivileged statx(STATX_SUBVOL) fallback.
            let mut fs = [0u8; 1024];
            let uuid =
                if unsafe { libc::ioctl(fd, 0x8400941f as libc::Ioctl, fs.as_mut_ptr()) } == 0 {
                    fs[16..32].try_into().unwrap()
                } else {
                    let mut raw = [0u8; 17];
                    if unsafe { libc::ioctl(fd, 0x80111500 as libc::Ioctl, raw.as_mut_ptr()) } != 0
                        || raw[0] != 16
                    {
                        return (None, None);
                    }
                    raw[1..].try_into().unwrap()
                };
            if uuid == [0; 16] {
                return (None, None);
            }
            let mut sub = [0u8; 504];
            let id = if unsafe { libc::ioctl(fd, 0x81f8943c as libc::Ioctl, sub.as_mut_ptr()) } == 0
            {
                let mut id = [0; 24];
                let tree = u64::from_ne_bytes(sub[..8].try_into().unwrap());
                id[..8].copy_from_slice(&tree.to_le_bytes());
                id[8..].copy_from_slice(&sub[296..312]);
                id
            } else {
                let Some(id) = btrfs_statx_subvolume(fd) else {
                    return (None, None);
                };
                id
            };
            if !valid_subvolume(&id) {
                return (None, None);
            }
            (Some(uuid), Some(id))
        }
        _ => (None, None),
    }
}

#[cfg(not(target_os = "linux"))]
fn volume_identity(directory: &File) -> (Option<[u8; 16]>, Option<[u8; 24]>) {
    (apfs_volume_uuid(directory), None)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

fn read_marker(directory: &File) -> Result<Option<Vec<u8>>> {
    let meta = match fs::openat(directory, ".sync", DIR_FLAGS, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let file = match fs::openat(
        &meta,
        "ID",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let status = file.metadata()?;
    ensure!(
        status.is_file() && status.dev() == directory.metadata()?.dev(),
        "invalid share ID file"
    );
    let mut value = Vec::new();
    file.take(41).read_to_end(&mut value)?;
    Ok(Some(value))
}

/// Call only after checking the persisted identity or legacy index witness.
/// Existing markers are never overwritten, including malformed markers.
pub(super) fn ensure_marker(
    root: &super::OpenDirectory,
    identity: RootIdentity,
    share: &[u8],
    folder_id: &str,
) -> Result<RootIdentity> {
    let Ok(local_id) = folder_id.parse::<i64>() else {
        return Ok(identity);
    };
    let directory = &root.0;
    ensure!(
        RootIdentity::observe(directory)? == identity,
        "share root changed"
    );
    let mut expected = share.to_vec();
    expected.extend(local_id.to_le_bytes());
    let marker = match read_marker(directory)? {
        Some(raw) => raw,
        None => {
            ensure!(identity.marker.is_none(), "share ID disappeared");
            let meta = root.child(b".sync", true)?;
            ensure!(
                meta.0.metadata()?.dev() == directory.metadata()?.dev(),
                "share ID on another mount"
            );
            // Write to a temporary file first and publish via atomic no-replace
            // rename / hard link so a crash or ENOSPC never leaves an empty or
            // truncated .sync/ID behind. On volumes without either operation
            // (for example exFAT), fall back to exclusive creation.
            let temp_name = format!(
                ".rustle-sync-id-{}.tmp",
                hex::encode(crate::crypto::random::<8>())
            );
            let mut file = File::from(fs::openat(
                &meta.0,
                temp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )?);
            let write_result = (|| -> std::io::Result<()> {
                file.write_all(&expected)?;
                file.sync_all()?;
                drop(file);
                super::rename_file_noclobber(
                    &meta.0,
                    std::ffi::OsStr::new(temp_name.as_str()),
                    &meta.0,
                    std::ffi::OsStr::new("ID"),
                )
            })();
            let _ = fs::unlinkat(&meta.0, temp_name.as_str(), AtFlags::empty());
            match write_result {
                Ok(()) => {}
                Err(error)
                    if error.kind() == std::io::ErrorKind::Unsupported
                        || error
                            .get_ref()
                            .is_some_and(|inner| inner.is::<super::NoClobberUnsupported>()) =>
                {
                    let mut direct = File::from(fs::openat(
                        &meta.0,
                        "ID",
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::from_bits_truncate(0o600),
                    )?);
                    direct.write_all(&expected)?;
                    direct.sync_all()?;
                }
                Err(error) => return Err(error.into()),
            }
            meta.0.sync_all()?;
            directory.sync_all()?;
            expected.clone()
        }
    };
    // First-time binding accepts an existing marker belonging to the same share
    // (share-only or share + prior local folder ID) so rebuilding storage or
    // re-adding an existing directory works. Already-bound shares are checked
    // against the full SHA-256 hash in RootIdentity::accepts before reaching here.
    ensure!(
        marker == expected
            || marker == share
            || (marker.len() == share.len() + 8 && marker.starts_with(share)),
        "share ID does not match registration"
    );
    let current = RootIdentity::observe(directory)?;
    ensure!(
        current.pair == identity.pair
            && current.volume_uuid == identity.volume_uuid
            && current.subvolume == identity.subvolume
            && current.marker == Some(Sha256::digest(marker).into()),
        "share root changed"
    );
    Ok(current)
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
            marker: Some([3; 32]),
            subvolume: None,
        };
        let current = RootIdentity {
            pair: [20, 123],
            volume_uuid: Some([1; 16]),
            marker: Some([3; 32]),
            subvolume: None,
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
            volume_uuid: Some([2; 16]),
            ..current
        }));
        assert!(!before.accepts(RootIdentity {
            pair: [20, 124],
            ..current
        }));
        assert!(!before.accepts(RootIdentity {
            marker: None,
            ..before
        }));
        assert!(!before.accepts(RootIdentity {
            marker: Some([4; 32]),
            ..before
        }));
        assert!(!RootIdentity {
            marker: None,
            ..before
        }
        .accepts(current));
        let mut sub1 = [1; 24];
        sub1[..8].copy_from_slice(&5u64.to_le_bytes());
        let mut sub2 = [2; 24];
        sub2[..8].copy_from_slice(&6u64.to_le_bytes());
        assert!(!RootIdentity {
            subvolume: Some(sub1),
            ..before
        }
        .accepts(RootIdentity {
            subvolume: Some(sub2),
            ..before
        }));
        let legacy = RootIdentity {
            volume_uuid: None,
            marker: None,
            ..before
        };
        assert!(!legacy.accepts(current));
        assert!(legacy.accepts(before));
        assert_eq!(
            RootIdentity::from_config(Some(
                &json!({"root_identity": [10, 123], "root_volume_uuid": "01".repeat(16), "root_id_hash": "03".repeat(32)})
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

    #[test]
    fn ensure_marker_is_atomic_and_accepts_same_share_marker_on_first_bind() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = super::super::OpenDirectory::root(tmp.path())?;
        let share = [7u8; 20];
        let initial = root.root_identity()?;
        let bound = ensure_marker(&root, initial, &share, "1001")?;
        let mut expected = share.to_vec();
        expected.extend(1001i64.to_le_bytes());
        assert_eq!(std::fs::read(tmp.path().join(".sync/ID"))?, expected);
        assert!(bound.marker.is_some());
        let names: Vec<_> = std::fs::read_dir(tmp.path().join(".sync"))?
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("ID")]);
        let rebound = ensure_marker(&root, bound, &share, "2002")?;
        assert_eq!(rebound.marker, bound.marker);
        assert_eq!(std::fs::read(tmp.path().join(".sync/ID"))?, expected);
        assert!(ensure_marker(&root, bound, &[9u8; 20], "2002").is_err());
        Ok(())
    }

    #[test]
    fn valid_subvolume_accepts_unprivileged_statx_tree_id() {
        let mut id = [0u8; 24];
        id[..8].copy_from_slice(&256u64.to_le_bytes());
        assert!(valid_subvolume(&id));
        assert!(!valid_subvolume(&[0u8; 24]));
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
