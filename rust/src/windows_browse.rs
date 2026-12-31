// SPDX-License-Identifier: MPL-2.0
//! Read-only local NTFS browsing foundation, not daemon path authorization.

use crate::windows_identity::{open_root_access, source_policy};
use crate::windows_names::windows_component_error;
use crate::windows_paths::{windows_display_path, windows_server_path};
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

type Row = (&'static str, String, String);
type Snapshot = (String, u64, bool, bool, bool, Vec<Row>);

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        info: *mut c_void,
        len: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        path: *const u16,
        available: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;
}

pub(crate) fn local_drive_roots() -> io::Result<Vec<String>> {
    // SAFETY: no arguments; subsequent drive names are NUL-terminated.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut roots = Vec::new();
    for i in 0..26 {
        let root = [65 + i, 58, 92, 0];
        if mask & (1 << i) != 0 && unsafe { GetDriveTypeW(root.as_ptr()) } == 3 {
            roots.push(format!("{}:\\", char::from_u32(65 + u32::from(i)).unwrap()));
        }
    }
    Ok(roots)
}

struct Pinned {
    files: Vec<File>,
    tokens: Vec<String>,
    canonical: String,
}

fn pin(raw: &str, listing: bool) -> io::Result<Pinned> {
    let ordinary = windows_server_path(raw).map_err(|_| invalid("invalid Windows server path"))?;
    if ordinary.starts_with("\\\\") {
        return Err(invalid(
            "UNC browsing is not yet supported; select a local drive",
        ));
    }
    let path = Path::new(&ordinary);
    let mut prefixes: Vec<&Path> = path.ancestors().filter(|p| p.is_absolute()).collect();
    prefixes.reverse();
    let mut files = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut canonical = String::new();
    for (i, prefix) in prefixes.iter().enumerate() {
        let access = if listing && i + 1 == prefixes.len() {
            0x81
        } else {
            0x80
        };
        let (file, token) = open_root_access(prefix, None, access)?;
        canonical = windows_display_path(
            prefix
                .canonicalize()?
                .to_str()
                .ok_or_else(|| invalid("non-Unicode path"))?,
        )
        .map_err(|_| invalid("invalid native Windows display path"))?;
        if !canonical
            .eq_ignore_ascii_case(prefix.to_str().ok_or_else(|| invalid("non-Unicode path"))?)
        {
            return Err(invalid(
                "Windows path alias is not an ordinary directory spelling",
            ));
        }
        if tokens
            .first()
            .is_some_and(|first| first.split(':').next() != token.split(':').next())
        {
            return Err(invalid("Windows browse path crossed a volume"));
        }
        files.push(file);
        tokens.push(token);
    }
    if files.is_empty() {
        return Err(invalid("missing Windows drive root"));
    }
    Ok(Pinned {
        files,
        tokens,
        canonical,
    })
}

fn entries(file: &File, path: &str) -> io::Result<Vec<Row>> {
    // FILE_ID_BOTH_DIR_INFO, aligned buffer. The native record supplies
    // attributes and names directly; no child path is opened or followed.
    let mut buffer = vec![0u64; 8192];
    let mut first = true;
    let mut rows = Vec::new();
    loop {
        // SAFETY: valid owning directory handle, aligned and sized output.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                if first { 11 } else { 10 },
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
            )
        };
        first = false;
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(18) {
                break;
            }
            return Err(err);
        }
        // SAFETY: u64 buffer initialized, reinterpret within its byte length.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer.len() * 8) };
        let mut offset = 0;
        loop {
            if offset + 104 > bytes.len() {
                return Err(invalid("invalid Windows directory record"));
            }
            let u32_at = |at: usize| {
                u32::from_le_bytes(bytes[offset + at..offset + at + 4].try_into().unwrap()) as usize
            };
            let next = u32_at(0);
            let attrs = u32_at(56) as u32;
            let length = u32_at(60);
            let end = offset + 104 + length;
            if length == 0
                || length % 2 != 0
                || end > bytes.len()
                || next != 0 && (next < 104 + length || offset + next >= bytes.len())
            {
                return Err(invalid("invalid Windows directory record"));
            }
            let encoded: Vec<u16> = bytes[offset + 104..end]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes(pair.try_into().unwrap()))
                .collect();
            if let Ok(name) = String::from_utf16(&encoded) {
                if source_policy(attrs, 0) == "ordinary"
                    && windows_component_error(name.as_bytes(), 255).is_none()
                {
                    let full = PathBuf::from(path)
                        .join(&name)
                        .to_str()
                        .ok_or_else(|| invalid("non-Unicode path"))?
                        .to_owned();
                    if rows.len() >= 100_000 {
                        return Err(invalid("Windows directory exceeds browse entry limit"));
                    }
                    rows.push((if attrs & 0x10 != 0 { "dir" } else { "file" }, name, full));
                }
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
    }
    rows.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(rows)
}

pub(crate) fn browse(
    raw: &str,
    restricted_root: &str,
    excluded: &[String],
) -> io::Result<Snapshot> {
    let root = pin(restricted_root, false)?;
    let candidate = pin(raw, true)?;
    let identity = candidate.tokens.last().unwrap();
    if !candidate.tokens.contains(root.tokens.last().unwrap()) {
        return Err(invalid("Windows directory outside configured root"));
    }
    let mut exclusions = Vec::new();
    for path in excluded {
        let other = pin(path, false)?;
        if other.tokens.contains(identity)
            || candidate.tokens.contains(other.tokens.last().unwrap())
        {
            return Err(invalid("Windows directory overlaps protected location"));
        }
        exclusions.push(other);
    }
    let rows = entries(candidate.files.last().unwrap(), &candidate.canonical)?;
    let guid = identity.split(':').next().unwrap();
    let volume: Vec<u16> = format!(r"\\?\Volume{{{guid}}}\")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut available = 0;
    // SAFETY: terminated native path and valid output; other outputs optional.
    if unsafe {
        GetDiskFreeSpaceExW(
            volume.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut access = Vec::new();
    for rights in [0x82 | 0x4, 0x80 | 0x20] {
        match open_root_access(Path::new(&candidate.canonical), Some(identity), rights) {
            Ok(_) => access.push(true),
            Err(error) if matches!(error.raw_os_error(), Some(5 | 19 | 32 | 33)) => {
                access.push(false)
            }
            Err(error) => return Err(error),
        }
    }
    Ok((
        candidate.canonical,
        available,
        true,
        access[0],
        access[1],
        rows,
    ))
}
