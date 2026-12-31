// SPDX-License-Identifier: MPL-2.0

//! Bounded new-file installation in an already authenticated Windows parent.
//! No daemon writer, root authorization, or replacement of existing files.

use crate::windows_identity::{observe_file, source_policy};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};

const MAX_INSTALL: usize = 2 * 1024 * 1024;
type Identity = (u64, [u8; 16]);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn busy(error: io::Error) -> io::Error {
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "Windows installation is busy; retry later",
        )
    } else {
        error
    }
}

fn leaf(name: &str) -> io::Result<()> {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if name.is_empty()
        || name.len() > 120
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
    {
        return Err(invalid("unsupported Windows install leaf"));
    }
    Ok(())
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        info: *mut c_void,
        len: u32,
    ) -> i32;
    fn GetFinalPathNameByHandleW(handle: *mut c_void, path: *mut u16, len: u32, flags: u32) -> u32;
    fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: i32,
        info: *const c_void,
        len: u32,
    ) -> i32;
}

fn query<T: Default>(file: &File, class: i32) -> io::Result<T> {
    let mut result = T::default();
    // SAFETY: these calls use matching repr(C) output structures.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            class,
            (&mut result as *mut T).cast(),
            size_of::<T>() as u32,
        )
    } == 0
    {
        return Err(busy(io::Error::last_os_error()));
    }
    Ok(result)
}

fn parent_id(file: &File) -> io::Result<Identity> {
    #[derive(Default)]
    #[repr(C)]
    struct Tag {
        attributes: u32,
        tag: u32,
    }
    #[derive(Default)]
    #[repr(C)]
    struct Id {
        volume: u64,
        id: [u8; 16],
    }
    let tag: Tag = query(file, 9)?;
    if source_policy(tag.attributes, tag.tag) != "ordinary" || tag.attributes & 0x10 == 0 {
        return Err(invalid("expected ordinary Windows destination directory"));
    }
    let id: Id = query(file, 18)?;
    if id.volume == 0 || id.id == [0; 16] {
        return Err(invalid("unknown Windows directory identity"));
    }
    Ok((id.volume, id.id))
}

fn open_parent(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0xA0)
        .share_mode(3)
        .custom_flags(0x02300000)
        .open(path)
        .map_err(busy)
}

pub(crate) struct WindowsInstallParent {
    file: File,
    identity: Identity,
    path: PathBuf,
}

impl WindowsInstallParent {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute()
            || !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        {
            return Err(invalid("expected ordinary local Windows drive path"));
        }
        let file = open_parent(path)?;
        let identity = parent_id(&file)?;
        let mut buffer = vec![0u16; 32768];
        // SAFETY: file owns the handle and buffer is writable for its full capacity.
        let count = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                1,
            )
        } as usize;
        if count == 0 || count >= buffer.len() {
            return Err(invalid("destination must have a local volume GUID path"));
        }
        let path = String::from_utf16(&buffer[..count])
            .map_err(|_| invalid("invalid destination path"))?;
        if !path.starts_with(r"\\?\Volume{") {
            return Err(invalid("destination must have a local volume GUID path"));
        }
        Ok(Self {
            file,
            identity,
            path: PathBuf::from(path),
        })
    }

    pub(crate) fn identity(&self) -> Identity {
        self.identity
    }

    pub(crate) fn install_verified(
        &self,
        expected: Identity,
        stage: &str,
        destination: &str,
        data: &[u8],
    ) -> io::Result<()> {
        leaf(stage)?;
        leaf(destination)?;
        if !stage.starts_with("rustle-stage-")
            || stage.eq_ignore_ascii_case(destination)
            || data.len() > MAX_INSTALL
        {
            return Err(invalid("invalid bounded stage request"));
        }
        if expected != self.identity
            || parent_id(&self.file)? != expected
            || parent_id(&open_parent(&self.path)?)? != expected
        {
            return Err(invalid("Windows destination identity changed"));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(0xC0010000)
            .share_mode(0)
            .custom_flags(0x00300000)
            .open(self.path.join(stage))
            .map_err(busy)?;
        let result = (|| {
            if observe_file(&file)?.volume != expected.0 {
                return Err(invalid("Windows stage volume changed"));
            }
            file.write_all(data).map_err(busy)?;
            file.sync_all().map_err(busy)?;
            file.seek(SeekFrom::Start(0)).map_err(busy)?;
            let mut actual = Vec::with_capacity(data.len() + 1);
            (&mut file)
                .take((data.len() + 1) as u64)
                .read_to_end(&mut actual)
                .map_err(busy)?;
            if actual != data {
                return Err(invalid("Windows stage verification failed"));
            }
            if parent_id(&self.file)? != expected
                || parent_id(&open_parent(&self.path)?)? != expected
            {
                return Err(invalid("Windows destination identity changed"));
            }
            #[repr(C)]
            struct Rename {
                flags: u32,
                root: *mut c_void,
                length: u32,
                name: [u16; 32768],
            }
            let mut record = Rename {
                flags: 0,
                root: std::ptr::null_mut(),
                length: 0,
                name: [0; 32768],
            };
            // Native NTFS rejected Win32 FileRenameInfo with RootDirectory
            // populated. Use an absolute volume GUID destination; the still
            // pinned parent and repeated identity check prevent stale mapping.
            let name: Vec<u16> = self
                .path
                .join(destination)
                .to_str()
                .ok_or_else(|| invalid("non-Unicode destination path"))?
                .encode_utf16()
                .collect();
            if name.len() >= record.name.len() {
                return Err(invalid("destination path exceeds native bound"));
            }
            record.length = (name.len() * 2) as u32;
            record.name[..name.len()].copy_from_slice(&name);
            // SAFETY: repr(C) matches FILE_RENAME_INFO; the still-open directory
            // handle pins the parent, and flags=0 never replaces a target.
            let ok = unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    3,
                    (&record as *const Rename).cast(),
                    (offset_of!(Rename, name) + (name.len() + 1) * 2).max(size_of::<u32>() * 6)
                        as u32,
                )
            };
            if ok == 0 {
                let error = busy(io::Error::last_os_error());
                return Err(io::Error::new(
                    error.kind(),
                    format!("Windows stage rename failed: {error}"),
                ));
            }
            Ok(())
        })();
        if result.is_err() {
            // Dispose only the exclusive stage handle, never an untrusted path.
            let delete: u8 = 1;
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    4,
                    (&delete as *const u8).cast(),
                    1,
                )
            } == 0
            {
                return Err(busy(io::Error::last_os_error()));
            }
        }
        result
    }
}
