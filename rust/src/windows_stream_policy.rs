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

// Native helpers are deliberately not connected to the sync daemon. The caller
// remains responsible for share/root authorization and signed metadata. Writes
// are only for private, disposable staging files, not live destination files.
#[cfg(windows)]
pub(crate) mod native {
    use super::{attribute_to_stream, stream_record_to_attribute, transferable_size};
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use std::path::{Component, Path, PathBuf, Prefix};

    const FLAGS: u32 = 0x02300000; // BACKUP_SEMANTICS | OPEN_REPARSE_POINT | OPEN_NO_RECALL
    const UNAVAILABLE: u32 = 0x400 | 0x1000 | 0x40000 | 0x80000 | 0x100000 | 0x400000;
    const MAX_ENUM: usize = 1024 * 1024;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileType(handle: *mut c_void) -> u32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            kind: i32,
            buf: *mut c_void,
            len: u32,
        ) -> i32;
        fn GetVolumeInformationByHandleW(
            handle: *mut c_void,
            name: *mut u16,
            name_len: u32,
            serial: *mut u32,
            max_component: *mut u32,
            flags: *mut u32,
            filesystem: *mut u16,
            filesystem_len: u32,
        ) -> i32;
        fn SetFileInformationByHandle(
            handle: *mut c_void,
            kind: i32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
    }

    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Unavailable or changed NTFS metadata",
        )
    }

    fn query(file: &File, kind: i32, buf: &mut [u8]) -> io::Result<()> {
        // SAFETY: the output buffer is valid for the passed size and the file
        // handle remains alive. Callers parse the specified information layout.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                kind,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
            )
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct Identity(pub [u8; 24], pub [u8; 24]);

    fn identity(file: &File, directory: bool) -> io::Result<[u8; 24]> {
        // SAFETY: handle is valid and owned by File.
        if unsafe { GetFileType(file.as_raw_handle()) } != 1 {
            return Err(invalid());
        }
        let mut tag = [0u8; 8];
        query(file, 9, &mut tag)?; // FileAttributeTagInfo
        let attr = u32::from_le_bytes(tag[..4].try_into().unwrap());
        if attr & UNAVAILABLE != 0 || tag[4..] != [0; 4] || (attr & 0x10 != 0) != directory {
            return Err(invalid());
        }
        let mut standard = [0u8; 24];
        query(file, 1, &mut standard)?; // FileStandardInfo
        if standard[20] != 0
            || (standard[21] != 0) != directory
            || u32::from_le_bytes(standard[16..20].try_into().unwrap()) == 0
        {
            return Err(invalid());
        }
        let mut id = [0; 24];
        query(file, 18, &mut id)?; // FileIdInfo
        if id[..8] == [0; 8] || id[8..] == [0; 16] {
            return Err(invalid());
        }
        Ok(id)
    }

    fn ntfs(file: &File) -> io::Result<()> {
        let mut filesystem = [0u16; 32];
        let mut flags = 0;
        // SAFETY: optional outputs are null, remaining outputs have the stated capacity.
        if unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut flags,
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if filesystem[..5] != [78, 84, 70, 83, 0] || flags & 0x40000 == 0 {
            return Err(invalid());
        }
        Ok(())
    }

    fn pin(path: &Path, directory: bool) -> io::Result<File> {
        let meta = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(3)
            .custom_flags(FLAGS)
            .open(path)?;
        let observed = identity(&meta, directory)?;
        // Metadata-only access by itself does not enforce Windows sharing
        // reservations. Pin the actual file/directory after preflight.
        let pinned = OpenOptions::new()
            .access_mode(0x81)
            .share_mode(1)
            .custom_flags(FLAGS)
            .open(path)?;
        if identity(&pinned, directory)? != observed {
            return Err(invalid());
        }
        Ok(pinned)
    }

    fn base_path(path: &Path) -> io::Result<()> {
        let mut components = path.components();
        if !matches!(components.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || components.next() != Some(Component::RootDir)
            || path.file_name().is_none()
        {
            return Err(invalid());
        }
        for c in components {
            let Component::Normal(name) = c else {
                return Err(invalid());
            };
            let wide: Vec<_> = name.encode_wide().collect();
            if wide
                .iter()
                .any(|&c| c < 32 || [58, 42, 63, 34, 60, 62, 124].contains(&c))
                || wide.last().is_none_or(|c| *c == 32 || *c == 46)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub(crate) struct Streams {
        path: PathBuf,
        base: File,
        dirs: Vec<File>,
        identity: Identity,
    }

    impl Streams {
        /// Pin each ordinary ancestor and the base, denying delete sharing.
        /// Only drive-absolute local NTFS files are supported. Reopening a
        /// previously observed file must supply its expected identity.
        pub(crate) fn open(path: &Path, expected: Option<Identity>) -> io::Result<Self> {
            base_path(path)?;
            let mut parents: Vec<_> = path.ancestors().skip(1).collect();
            parents.reverse();
            let mut dirs = Vec::new();
            for parent in parents {
                let dir = pin(parent, true)?;
                identity(&dir, true)?;
                dirs.push(dir);
            }
            let dir = dirs.last().ok_or_else(invalid)?;
            let base = pin(path, false)?;
            ntfs(&base)?;
            let observed = Identity(identity(dir, true)?, identity(&base, false)?);
            if expected.is_some_and(|e| e != observed) {
                return Err(invalid());
            }
            Ok(Self {
                path: path.into(),
                base,
                dirs,
                identity: observed,
            })
        }

        pub(crate) fn identity(&self) -> Identity {
            self.identity
        }

        fn recheck(&self) -> io::Result<()> {
            if identity(self.dirs.last().ok_or_else(invalid)?, true)? != self.identity.0
                || identity(&self.base, false)? != self.identity.1
            {
                return Err(invalid());
            }
            Ok(())
        }

        fn single_link(&self) -> io::Result<()> {
            let mut standard = [0u8; 24];
            query(&self.base, 1, &mut standard)?;
            if standard[16..20] != 1u32.to_le_bytes() {
                return Err(invalid());
            }
            Ok(())
        }

        fn stream_path(&self, key: &[u8]) -> io::Result<PathBuf> {
            let name = attribute_to_stream(key).ok_or_else(invalid)?;
            let mut path = self.path.as_os_str().to_os_string();
            path.push(":");
            path.push(std::str::from_utf8(&name).map_err(|_| invalid())?);
            path.push(":$DATA");
            Ok(path.into())
        }

        /// A successful enumeration is complete; oversized/empty owned streams
        /// and noncanonical case aliases are errors, never missing attributes.
        pub(crate) fn list(&self) -> io::Result<BTreeMap<Vec<u8>, u64>> {
            self.recheck()?;
            let mut buf = vec![0; MAX_ENUM];
            query(&self.base, 7, &mut buf)?; // FileStreamInfo (bounded, fail on overflow)
            let mut result = BTreeMap::new();
            let mut offset = 0usize;
            loop {
                let header = buf.get(offset..offset + 24).ok_or_else(invalid)?;
                let next = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
                let n = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
                let size = u64::from_le_bytes(header[8..16].try_into().unwrap());
                let bytes = buf.get(offset + 24..offset + 24 + n).ok_or_else(invalid)?;
                if n == 0 || n % 2 != 0 {
                    return Err(invalid());
                }
                let wide: Vec<_> = bytes
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect();
                if let Ok(name) = String::from_utf16(&wide) {
                    let raw = name.as_bytes();
                    if let Some(attr) = stream_record_to_attribute(raw) {
                        if !transferable_size(size) || result.insert(attr, size).is_some() {
                            return Err(invalid());
                        }
                    } else if stream_record_to_attribute(
                        name.to_ascii_lowercase()
                            .replace(":$data", ":$DATA")
                            .as_bytes(),
                    )
                    .is_some()
                    {
                        return Err(invalid());
                    }
                }
                if next == 0 {
                    break;
                }
                if next < 24 + n || next % 8 != 0 || next > MAX_ENUM - offset {
                    return Err(invalid());
                }
                offset += next;
            }
            self.recheck()?;
            Ok(result)
        }

        pub(crate) fn read(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
            let path = self.stream_path(key)?;
            let Some(size) = self.list()?.get(key).copied() else {
                return Ok(None);
            };
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(FLAGS)
                .open(path)?;
            if identity(&file, false)? != self.identity.1 || self.list()?.get(key) != Some(&size) {
                return Err(invalid());
            }
            let mut value = Vec::new();
            (&mut file).take(size + 1).read_to_end(&mut value)?;
            if value.len() as u64 != size || self.list()?.get(key) != Some(&size) {
                return Err(invalid());
            }
            Ok(Some(value))
        }

        /// Caller must own this private staged file exclusively, with no
        /// concurrent namespace writers. Failure means discard the staging
        /// file; this helper does not atomically publish live destinations.
        pub(crate) fn write_staged(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
            if !transferable_size(value.len() as u64) {
                return Err(invalid());
            }
            self.single_link()?;
            let path = self.stream_path(key)?;
            let existing = self.list()?.contains_key(key);
            let mut opts = OpenOptions::new();
            opts.write(true).share_mode(0).custom_flags(FLAGS);
            if !existing {
                opts.create_new(true);
            } // never open a case alias
            let mut file = opts.open(path)?;
            if identity(&file, false)? != self.identity.1 {
                return Err(invalid());
            }
            if existing && !self.list()?.contains_key(key) {
                return Err(invalid());
            }
            file.write_all(value)?;
            file.set_len(value.len() as u64)?;
            file.sync_all()?;
            drop(file);
            if self.read(key)?.as_deref() != Some(value) {
                return Err(invalid());
            }
            Ok(())
        }

        /// Only caller-owned staging files. Unowned streams and the base
        /// file are never deletion targets; unrelated metadata is preserved.
        pub(crate) fn remove_staged(&self, key: &[u8]) -> io::Result<bool> {
            self.single_link()?;
            let path = self.stream_path(key)?;
            if !self.list()?.contains_key(key) {
                return Ok(false);
            }
            let file = OpenOptions::new()
                .access_mode(0x10080)
                .share_mode(0)
                .custom_flags(FLAGS)
                .open(path)?;
            if identity(&file, false)? != self.identity.1 || !self.list()?.contains_key(key) {
                return Err(invalid());
            }
            let mut delete = 1i32; // Win32 FILE_DISPOSITION_INFO.DeleteFile
            // SAFETY: valid selected named-stream handle with DELETE access;
            // never set disposition on the ordinary file handle.
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    4,
                    (&mut delete as *mut i32).cast(),
                    4,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            drop(file);
            if self.list()?.contains_key(key) {
                return Err(invalid());
            }
            Ok(true)
        }
    }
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
        if let Some(path) = std::env::var_os("RUSTLE_ADS_RESTART_PATH") {
            let id = std::env::var("RUSTLE_ADS_RESTART_ID").unwrap();
            let raw = hex(&id);
            let identity =
                native::Identity(raw[..24].try_into().unwrap(), raw[24..].try_into().unwrap());
            let streams =
                native::Streams::open(std::path::Path::new(&path), Some(identity)).unwrap();
            assert_eq!(
                streams.read(b"user.rustle.ntfs.label").unwrap().as_deref(),
                Some(b"2".as_slice())
            );
            return;
        }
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
        let attr = b"user.rustle.ntfs.label";
        let stream =
            std::path::PathBuf::from(format!("{}:rustle.user.label:$DATA", base.display()));
        let external =
            std::path::PathBuf::from(format!("{}:Zone.Identifier:$DATA", base.display()));
        fs::write(&external, b"local metadata").unwrap();
        let identity;
        {
            let streams = native::Streams::open(&base, None).unwrap();
            identity = streams.identity();
            assert_eq!(streams.read(attr).unwrap(), None);
            assert!(!streams.remove_staged(attr).unwrap());
            streams.write_staged(attr, b"first").unwrap();
            assert_eq!(
                streams.read(attr).unwrap().as_deref(),
                Some(b"first".as_slice())
            );
            assert_eq!(streams.list().unwrap().get(attr.as_slice()), Some(&5));
            streams.write_staged(attr, b"2").unwrap();
            assert_eq!(fs::read(&stream).unwrap(), b"2");
            assert!(streams.write_staged(b"user.Zone.Identifier", b"x").is_err());
            assert!(streams.remove_staged(b"user.Zone.Identifier").is_err());
            assert!(streams.write_staged(attr, b"").is_err());
            assert!(streams.write_staged(attr, &vec![0; 65537]).is_err());
            assert_eq!(
                streams.read(attr).unwrap().as_deref(),
                Some(b"2".as_slice())
            );
            assert_eq!(fs::read(&base).unwrap(), b"ordinary file");
            assert_eq!(fs::read(&external).unwrap(), b"local metadata");
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        }
        // A fresh process opens the NTFS file with retained identity.
        let id: String = identity
            .0
            .iter()
            .chain(&identity.1)
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("native_named_data_stream_is_not_an_ordinary_path")
                .env("RUSTLE_ADS_RESTART_PATH", &base)
                .env("RUSTLE_ADS_RESTART_ID", id)
                .status()
                .unwrap()
                .success()
        );
        {
            let streams = native::Streams::open(&base, Some(identity)).unwrap();
            assert_eq!(
                streams.read(attr).unwrap().as_deref(),
                Some(b"2".as_slice())
            );
            assert!(streams.remove_staged(attr).unwrap());
            assert_eq!(streams.read(attr).unwrap(), None);
        }
        assert_eq!(fs::read(&external).unwrap(), b"local metadata");
        assert_eq!(fs::read(&base).unwrap(), b"ordinary file");
        for value in [vec![], vec![0; 65537]] {
            fs::write(&stream, value).unwrap();
            {
                let streams = native::Streams::open(&base, Some(identity)).unwrap();
                assert!(streams.list().is_err());
                assert!(streams.read(attr).is_err());
            }
            fs::remove_file(&stream).unwrap();
        }
        fs::write(&stream, b"locked").unwrap();
        {
            use std::os::windows::fs::OpenOptionsExt;
            let streams = native::Streams::open(&base, Some(identity)).unwrap();
            let lock = fs::OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&stream)
                .unwrap();
            assert!(streams.read(attr).is_err());
            drop(lock);
            assert_eq!(
                streams.read(attr).unwrap().as_deref(),
                Some(b"locked".as_slice())
            );
        }
        let linked = root.join("linked.dat");
        fs::hard_link(&base, &linked).unwrap();
        {
            let streams = native::Streams::open(&base, Some(identity)).unwrap();
            assert!(streams.write_staged(attr, b"no").is_err());
            assert!(streams.remove_staged(attr).is_err());
        }
        assert_eq!(fs::read(&stream).unwrap(), b"locked");
        fs::remove_file(linked).unwrap();
        fs::remove_file(&stream).unwrap();
        let alias = std::path::PathBuf::from(format!("{}:RUSTLE.USER.LABEL:$DATA", base.display()));
        fs::write(&alias, b"unchanged").unwrap();
        {
            let streams = native::Streams::open(&base, Some(identity)).unwrap();
            assert!(streams.write_staged(attr, b"x").is_err());
        }
        assert_eq!(fs::read(&alias).unwrap(), b"unchanged");
        assert!(native::Streams::open(&stream, None).is_err());
        fs::rename(&base, root.join("old.dat")).unwrap();
        fs::write(&base, b"replacement").unwrap();
        assert!(native::Streams::open(&base, Some(identity)).is_err());
    }
}
