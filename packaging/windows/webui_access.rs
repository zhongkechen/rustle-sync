// SPDX-License-Identifier: MPL-2.0

//! Per-user launcher configuration and an authenticated readiness probe.
//! No browser integration, tray executable or non-loopback/TLS support.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[path = "webui_acl.rs"]
mod acl_policy;

const PREFIX: &str = "{\"webui\":{\"api_key\":\"";
const SUFFIX: &str = "\"}}\n";

pub struct PrivateAccess {
    config: PathBuf,
    // Deliberately no Debug or Display implementation.
    key: String,
}

impl PrivateAccess {
    pub fn config(&self) -> &Path {
        &self.config
    }

    /// Only for an explicit user-initiated reveal, not diagnostics or URLs.
    pub fn key_for_user(&self) -> &str {
        &self.key
    }

    /// The directory is below the caller's trusted per-user profile.
    /// The generated file is never overwritten or silently regenerated.
    pub fn first_run(directory: &Path) -> io::Result<Self> {
        let config = directory.join("webui.json");
        if private_io::directory(directory)? {
            let key = private_io::random_key()?;
            let mut file = private_io::create_config(&config)?;
            write!(file, "{PREFIX}{key}{SUFFIX}")?;
            file.sync_all()?;
            return Ok(Self { config, key });
        }
        // Existing directory with a missing file is not first run: it could
        // be a damaged profile. Recovery must be an explicit action.
        let key = read_private_key(&config)?;
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other(
                "invalid generated Web UI configuration; recover explicitly",
            ));
        }
        Ok(Self { config, key })
    }

    /// Explicit config bytes are not changed. This limited parser supports
    /// only the canonical API-key-only object, so an unverified config can
    /// never cause an unauthenticated daemon to launch. General JSONC config
    /// import, Basic-only and TLS remain separate work.
    pub fn explicit_api_config(config: &Path, key: String) -> io::Result<Self> {
        let access = Self {
            config: config.to_owned(),
            key,
        };
        access.verify_config()?;
        Ok(access)
    }

    pub fn verify_config(&self) -> io::Result<()> {
        if read_private_key(&self.config)? != self.key {
            return Err(io::Error::other(
                "Web UI credential does not match private configuration",
            ));
        }
        Ok(())
    }

    /// Connect and verify the server-side established connection belongs to
    /// the child *before* transmitting a credential. Checking only the
    /// listener before connect would leave a port-reuse race.
    pub fn ready(
        &self,
        endpoint: SocketAddrV4,
        owner: impl Fn(SocketAddrV4, SocketAddrV4) -> io::Result<bool>,
    ) -> io::Result<bool> {
        if *endpoint.ip() != std::net::Ipv4Addr::LOCALHOST {
            return Err(io::Error::other("private readiness requires IPv4 loopback"));
        }
        fn request(
            endpoint: SocketAddrV4,
            key: Option<&str>,
            owner: &impl Fn(SocketAddrV4, SocketAddrV4) -> io::Result<bool>,
        ) -> io::Result<Option<u16>> {
            let mut stream =
                TcpStream::connect_timeout(&endpoint.into(), Duration::from_millis(500))?;
            stream.set_read_timeout(Some(Duration::from_millis(500)))?;
            stream.set_write_timeout(Some(Duration::from_millis(500)))?;
            let std::net::SocketAddr::V4(client) = stream.local_addr()? else {
                return Ok(None);
            };
            if !owner(endpoint, client)? {
                return Ok(None);
            }
            write!(
                stream,
                "GET /api/v2/client HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n"
            )?;
            if let Some(key) = key {
                write!(stream, "X-Api-Key: {key}\r\n")?;
            }
            stream.write_all(b"\r\n")?;
            let mut response = BufReader::new(stream);
            let mut line = Vec::new();
            use std::io::Read;
            response.by_ref().take(256).read_until(b'\n', &mut line)?;
            if !line.ends_with(b"\r\n") {
                return Ok(None);
            }
            let mut fields = line.split(|b| *b == b' ');
            if !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
                return Ok(None);
            }
            Ok(fields
                .next()
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|s| s.parse().ok()))
        }
        Ok(request(endpoint, None, &owner)? == Some(401)
            && request(endpoint, Some(&self.key), &owner)? == Some(200))
    }
}

fn read_private_key(config: &Path) -> io::Result<String> {
    use std::io::Read;
    let file = private_io::open_config(config)?;
    let mut text = String::new();
    file.take(8192)
        .read_to_string(&mut text)
        .map_err(|_| io::Error::other("invalid private Web UI configuration"))?;
    // This is intentionally not a general JSON/JSONC parser. Reject anything
    // except the exact canonical object and a single ASCII header-safe token.
    // Quotes and backslashes would require JSON escape interpretation.
    let key = text
        .strip_prefix(PREFIX)
        .and_then(|s| s.strip_suffix(SUFFIX))
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 4096
                && s.bytes()
                    .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
        })
        .ok_or_else(|| {
            io::Error::other("invalid private Web UI configuration; recover explicitly")
        })?;
    Ok(key.to_owned())
}

#[cfg(windows)]
mod private_io {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;

    type Handle = *mut c_void;
    const READ_CONTROL: u32 = 0x20000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x02000000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        bytes_in_use: u32,
        bytes_free: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(handle: Handle) -> Handle;
        fn CreateDirectoryW(path: *const u16, sa: *mut SecurityAttributes) -> i32;
        fn CreateFileW(
            path: *const u16,
            access: u32,
            share: u32,
            sa: *mut SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            data: *mut c_void,
            size: u32,
            needed: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: Handle,
            kind: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            sd: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn IsValidAcl(acl: *mut c_void) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn GetAclInformation(
            acl: *mut c_void,
            info: *mut AclSizeInformation,
            size: u32,
            class: u32,
        ) -> i32;
        fn EqualSid(first: *const c_void, second: *const c_void) -> i32;
    }
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: Handle, buffer: *mut u8, size: u32, flags: u32) -> i32;
    }

    struct OwnedHandle(Handle);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct LocalAllocation(*mut c_void);
    impl Drop for LocalAllocation {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    fn wide(value: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
        let mut result: Vec<u16> = value.encode_wide().collect();
        if result.contains(&0) {
            return Err(io::Error::other("invalid private path"));
        }
        result.push(0);
        Ok(result)
    }
    // TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
    fn current_sid() -> io::Result<Vec<usize>> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), 8, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(token);
        let mut needed = 0;
        unsafe {
            GetTokenInformation(token.0, 1, null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > 65536 {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe { GetTokenInformation(token.0, 1, data.as_mut_ptr().cast(), needed, &mut needed) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        // The API writes a PSID into the caller-owned buffer; never read it
        // as an unchecked address. Validate its extent before any SID API.
        token_sid(&data)?;
        Ok(data)
    }
    fn token_sid(data: &[usize]) -> io::Result<&[u8]> {
        let invalid = || io::Error::other("invalid Windows user SID");
        let address = *data.first().ok_or_else(invalid)?;
        let offset = address
            .checked_sub(data.as_ptr() as usize)
            .filter(|offset| *offset >= std::mem::size_of::<usize>() && *offset % 4 == 0)
            .ok_or_else(invalid)?;
        // SAFETY: data is fully initialized, aligned caller-owned storage.
        let bytes = unsafe {
            std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), std::mem::size_of_val(data))
        };
        acl_policy::sid_bytes(bytes.get(offset..).ok_or_else(invalid)?).ok_or_else(invalid)
    }
    fn descriptor(directory: bool) -> io::Result<LocalAllocation> {
        let token = current_sid()?;
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(token_sid(&token)?.as_ptr().cast(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if text.is_null() {
            return Err(io::Error::other("invalid Windows user SID"));
        }
        let _allocated = LocalAllocation(text.cast());
        let mut length = 0;
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) })
            .map_err(|_| io::Error::other("invalid Windows user SID"))?;
        let inherit = if directory { "OICI" } else { "" };
        let sddl = format!("O:{sid}D:P(A;{inherit};FA;;;{sid})");
        let sddl = wide(sddl.as_ref())?;
        let mut sd = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalAllocation(sd))
    }
    fn attributes(sd: &LocalAllocation) -> SecurityAttributes {
        SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd.0,
            inherit: 0,
        }
    }
    fn verify(file: &File, directory: bool) -> io::Result<()> {
        let metadata = file.metadata()?;
        let invalid = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe private Web UI path or ACL",
            )
        };
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || metadata.is_dir() != directory
        {
            return Err(invalid());
        }
        let token = current_sid()?;
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut sd = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                1,
                1 | 4,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // All three outputs are owned by the single security descriptor.
        // Keep it alive for the entire check, including the bounded ACL view.
        let _sd = LocalAllocation(sd);
        let sid = token_sid(&token)?;
        let mut control = 0u16;
        let mut revision = 0;
        if sd.is_null()
            || owner.is_null()
            || acl.is_null()
            || unsafe { IsValidSid(owner) } == 0
            || unsafe { EqualSid(owner, sid.as_ptr().cast()) } == 0
            || unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0
            || control & 0x1000 == 0
            || unsafe { IsValidAcl(acl) } == 0
        {
            return Err(invalid());
        }
        let mut info = AclSizeInformation {
            ace_count: 0,
            bytes_in_use: 0,
            bytes_free: 0,
        };
        // AclSizeInformation = 2. Use the OS-reported used size, not an
        // unchecked ACE pointer or a length read through an arbitrary pointer.
        if unsafe {
            GetAclInformation(
                acl,
                &mut info,
                std::mem::size_of::<AclSizeInformation>() as u32,
                2,
            )
        } == 0
            || info.ace_count != 1
            || !(16..=u16::MAX as u32).contains(&info.bytes_in_use)
        {
            return Err(invalid());
        }
        // SAFETY: GetSecurityInfo allocated the descriptor and returned the
        // non-null ACL within it; IsValidAcl and GetAclInformation verified
        // its structure and exact bytes in use. _sd retains the allocation.
        let bytes =
            unsafe { std::slice::from_raw_parts(acl.cast::<u8>(), info.bytes_in_use as usize) };
        if !acl_policy::private_acl_matches(bytes, sid, directory) {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn directory(path: &Path) -> io::Result<bool> {
        let name = wide(path.as_os_str())?;
        let sd = descriptor(true)?;
        let created = unsafe { CreateDirectoryW(name.as_ptr(), &mut attributes(&sd)) } != 0;
        if !created {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        verify(&file, true)?;
        Ok(created)
    }
    pub fn create_config(path: &Path) -> io::Result<File> {
        let name = wide(path.as_os_str())?;
        let sd = descriptor(false)?;
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                0x40000000 | READ_CONTROL | FILE_READ_ATTRIBUTES,
                0,
                &mut attributes(&sd),
                1,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_handle(handle.cast()) };
        verify(&file, false)?;
        Ok(file)
    }
    pub fn open_config(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        verify(&file, false)?;
        Ok(file)
    }
    pub fn random_key() -> io::Result<String> {
        let mut bytes = [0u8; 32];
        if unsafe { BCryptGenRandom(null_mut(), bytes.as_mut_ptr(), 32, 2) } != 0 {
            return Err(io::Error::other("Windows credential generation failed"));
        }
        Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
    }
}
