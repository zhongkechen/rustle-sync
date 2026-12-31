// SPDX-License-Identifier: MPL-2.0

//! Windows handle observations for a future v1 store, not authorization to scan.

use std::io;

const EPOCH_TICKS: i128 = 116_444_736_000_000_000;

fn unix_ns(ticks: i64) -> io::Result<i64> {
    if ticks < 0 {
        return Err(invalid("invalid Windows file time"));
    }
    let nanoseconds = (i128::from(ticks) - EPOCH_TICKS) * 100;
    i64::try_from(nanoseconds).map_err(|_| invalid("Windows file time is outside v1 range"))
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// FILE_ID_INFO's opaque bytes are interpreted little-endian by both engines.
/// Refuse unrepresentable or zero identities instead of truncating or hashing.
pub(crate) fn v1_stamp(
    volume: u64,
    file_id: [u8; 16],
    size: i64,
    modified: i64,
    changed: i64,
) -> io::Result<[i64; 5]> {
    let volume =
        i64::try_from(volume).map_err(|_| invalid("Windows volume is outside v1 range"))?;
    let inode = i64::try_from(u128::from_le_bytes(file_id))
        .map_err(|_| invalid("Windows file ID is outside v1 range"))?;
    if volume <= 0 || inode <= 0 || size < 0 {
        return Err(invalid("invalid Windows file observation"));
    }
    Ok([volume, inode, size, unix_ns(modified)?, unix_ns(changed)?])
}

/// Conservative policy for both directories and files. Even hydrated cloud
/// reparse points are unsupported: this is not a Cloud Files integration.
pub(crate) fn source_policy(attributes: u32, tag: u32) -> &'static str {
    const PROVIDER_ATTRIBUTES: u32 = 0x1000     // OFFLINE
        | 0x00040000                           // RECALL_ON_OPEN (also EA)
        | 0x00080000                           // PINNED
        | 0x00100000                           // UNPINNED
        | 0x00400000; // RECALL_ON_DATA_ACCESS
    if attributes & PROVIDER_ATTRIBUTES != 0 || tag & !0x0000f000 == 0x9000001a {
        "provider-unavailable"
    } else if attributes & 0x400 != 0 || tag != 0 {
        "unsupported-reparse"
    } else {
        "ordinary"
    }
}

/// Canonical, lossless local NTFS root observation token. Unlike v1 file
/// fingerprints, this retains all 128 bits of the directory ID. No path or
/// drive letter is stored. This is not a share marker or authorization.
pub(crate) fn root_token(guid: &str, volume: u64, id: [u8; 16]) -> io::Result<String> {
    if guid.len() != 36
        || !guid.bytes().enumerate().all(|(n, b)| {
            if [8, 13, 18, 23].contains(&n) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || guid.bytes().all(|b| b == b'0' || b == b'-')
        || volume == 0
        || id == [0; 16]
    {
        return Err(invalid("invalid Windows root identity"));
    }
    let hex_id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}:{volume:016x}:{hex_id}",
        guid.to_ascii_lowercase()
    ))
}

#[cfg(windows)]
mod native {
    use super::{invalid, source_policy};
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    #[repr(C)]
    #[derive(Default)]
    struct FileBasicInfo {
        created: i64,
        accessed: i64,
        modified: i64,
        changed: i64,
        attributes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileStandardInfo {
        allocation: i64,
        size: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileAttributeTagInfo {
        attributes: u32,
        tag: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileIdInfo {
        volume: u64,
        id: [u8; 16],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFinalPathNameByHandleW(
            handle: *mut c_void,
            path: *mut u16,
            length: u32,
            flags: u32,
        ) -> u32;
        fn GetVolumeInformationByHandleW(
            handle: *mut c_void,
            volume_name: *mut u16,
            volume_name_size: u32,
            serial: *mut u32,
            max_component: *mut u32,
            filesystem_flags: *mut u32,
            filesystem_name: *mut u16,
            filesystem_name_size: u32,
        ) -> i32;
        fn GetFileType(handle: *mut c_void) -> u32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: i32,
            info: *mut c_void,
            length: u32,
        ) -> i32;
    }

    fn query<T: Default>(file: &File, class: i32) -> io::Result<T> {
        let mut result = T::default();
        // SAFETY: caller uses the matching repr(C) native structure for
        // each information class; result is a suitably sized output buffer.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                (&mut result as *mut T).cast(),
                size_of::<T>() as u32,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Observation {
        pub(crate) volume: u64,
        pub(crate) id: [u8; 16],
        pub(crate) size: i64,
        pub(crate) modified: i64,
        pub(crate) changed: i64,
    }

    impl Observation {
        pub(crate) fn v1_stamp(self) -> io::Result<[i64; 5]> {
            super::v1_stamp(self.volume, self.id, self.size, self.modified, self.changed)
        }
    }

    fn enforce_policy(attributes: u32, tag: u32) -> io::Result<()> {
        match source_policy(attributes, tag) {
            "provider-unavailable" => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows provider-managed or offline source unavailable; retain existing data and index",
            )),
            "unsupported-reparse" => Err(invalid("unsupported Windows reparse point")),
            _ => Ok(()),
        }
    }

    fn read(file: &File) -> io::Result<Observation> {
        // Query metadata only; never read an unavailable source to see if it works.
        let tag: FileAttributeTagInfo = query(file, 9)?;
        enforce_policy(tag.attributes, tag.tag)?;
        let basic: FileBasicInfo = query(file, 0)?;
        enforce_policy(basic.attributes, tag.tag)?;
        let standard: FileStandardInfo = query(file, 1)?;
        let identity: FileIdInfo = query(file, 18)?;
        if basic.attributes & (0x10 | 0x400) != 0
            || standard.directory != 0
            || standard.delete_pending != 0
            || standard.links == 0
        {
            return Err(invalid(
                "expected a regular available non-reparse Windows file",
            ));
        }
        let after: FileAttributeTagInfo = query(file, 9)?;
        enforce_policy(after.attributes, after.tag)?;
        Ok(Observation {
            volume: identity.volume,
            id: identity.id,
            size: standard.size,
            modified: basic.modified,
            changed: basic.changed,
        })
    }

    fn volume_guid(file: &File) -> io::Result<String> {
        // VOLUME_NAME_GUID | FILE_NAME_OPENED. The volume must be available
        // through a local volume GUID, not a remote redirector or drive alias.
        let mut buffer = vec![0u16; 32768];
        // SAFETY: buffer and the owned handle are valid for the whole call.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                9,
            )
        } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length >= buffer.len() {
            return Err(invalid("Windows root path exceeds native bound"));
        }
        // Only decode the ASCII volume prefix, not the possibly non-Unicode path.
        let prefix: &[u16] = &[92, 92, 63, 92, 86, 111, 108, 117, 109, 101, 123];
        if !buffer[..length].starts_with(prefix)
            || length < 49
            || buffer[47] != 125
            || buffer[48] != 92
        {
            return Err(invalid("expected local Windows volume GUID"));
        }
        String::from_utf16(&buffer[11..47]).map_err(|_| invalid("invalid Windows volume GUID"))
    }

    fn require_ntfs(file: &File) -> io::Result<()> {
        let mut name = [0u16; 32];
        // SAFETY: the owned handle and output buffer are valid; other
        // optional outputs are not requested.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if name[..5] != [78, 84, 70, 83, 0] {
            return Err(invalid("expected local NTFS Windows volume"));
        }
        Ok(())
    }

    fn directory_token(file: &File) -> io::Result<String> {
        let tag: FileAttributeTagInfo = query(file, 9)?;
        enforce_policy(tag.attributes, tag.tag)?;
        let basic: FileBasicInfo = query(file, 0)?;
        enforce_policy(basic.attributes, tag.tag)?;
        let standard: FileStandardInfo = query(file, 1)?;
        if basic.attributes & 0x10 == 0
            || standard.directory == 0
            || standard.delete_pending != 0
            || standard.links == 0
        {
            return Err(invalid("expected available ordinary Windows directory"));
        }
        let identity: FileIdInfo = query(file, 18)?;
        require_ntfs(file)?;
        let guid = volume_guid(file)?;
        let after: FileAttributeTagInfo = query(file, 9)?;
        enforce_policy(after.attributes, after.tag)?;
        super::root_token(&guid, identity.volume, identity.id)
    }

    /// Opens the terminal directory without following a reparse point or
    /// recalling provider data. Returns the pinned handle with its identity;
    /// closing it ends rename/delete protection. This does not validate
    /// ancestors or the registered .sync/ID marker.
    pub(crate) fn open_root(path: &Path, expected: Option<&str>) -> io::Result<(File, String)> {
        open_root_access(path, expected, 0x81)
    }

    /// Same identity verification with explicit non-mutating access rights
    /// (for example, FILE_LIST_DIRECTORY or testing FILE_ADD_FILE access).
    pub(crate) fn open_root_access(
        path: &Path,
        expected: Option<&str>,
        access: u32,
    ) -> io::Result<(File, String)> {
        if !path.is_absolute() {
            return Err(invalid("expected absolute Windows root path"));
        }
        let file = std::fs::OpenOptions::new()
            // Attribute-only opens do not enforce share restrictions.
            .access_mode(access | 0x81)
            .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, deny delete
            .custom_flags(0x02000000 | 0x00200000 | 0x00100000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT | OPEN_NO_RECALL
            .open(path)?;
        // SAFETY: the owned file handle remains valid.
        if unsafe { GetFileType(file.as_raw_handle()) } != 1 {
            return Err(invalid("expected Windows disk directory"));
        }
        let first = directory_token(&file)?;
        if first != directory_token(&file)? {
            return Err(invalid("Windows root changed while being observed"));
        }
        if expected.is_some_and(|registered| registered != first) {
            return Err(invalid(
                "Windows root identity changed; preserve existing state",
            ));
        }
        Ok((file, first))
    }

    /// Observe a pinned disk handle. This does not prove trusted traversal or
    /// root identity. Never use it alone to publish, replace or infer deletion.
    pub(crate) fn observe_file(file: &File) -> io::Result<Observation> {
        // SAFETY: the open File owns a valid handle for the duration of the call.
        if unsafe { GetFileType(file.as_raw_handle()) } != 1 {
            return Err(invalid("expected a regular Windows disk file"));
        }
        let first = read(file)?;
        if first != read(file)? {
            return Err(invalid("Windows file changed while being observed"));
        }
        Ok(first)
    }
}

#[cfg(windows)]
pub(crate) use native::{observe_file, open_root, open_root_access, Observation};
