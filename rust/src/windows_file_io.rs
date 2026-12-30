// SPDX-License-Identifier: MPL-2.0

//! Read-only bounded piece source for an already trusted Windows parent.
//! The future caller must validate parent/root identity, authorization and
//! signed hashes separately. Not a live daemon path traversal API.

use crate::windows_identity::{observe_file, Observation};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

const MAX_PIECE: usize = 2 * 1024 * 1024;
const NO_RECALL_REPARSE: u32 = 0x00100000 | 0x00200000;

#[link(name = "kernel32")]
extern "system" {
    fn ReOpenFile(handle: *mut c_void, access: u32, share: u32, flags: u32) -> *mut c_void;
}

fn busy(error: io::Error) -> io::Error {
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        io::Error::new(io::ErrorKind::WouldBlock, "Windows source file is busy")
    } else {
        error
    }
}

pub(crate) struct WindowsFileSource {
    file: File,
    observation: Observation,
}

impl WindowsFileSource {
    /// Read-only and existing, deny write/delete sharing, never follow the
    /// final reparse point. observe_file rejects nonregular disk handles.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        // Metadata-only access first. In particular, never request file data
        // for an entry with OFFLINE, recall, or Cloud Files metadata.
        let metadata = OpenOptions::new()
            .access_mode(0x80) // FILE_READ_ATTRIBUTES
            .share_mode(1)
            .custom_flags(NO_RECALL_REPARSE | 0x02000000) // BACKUP_SEMANTICS
            .open(path)
            .map_err(busy)?;
        let before = observe_file(&metadata).map_err(busy)?;
        // Reopen the *same file object*, not a potentially substituted path.
        // Preserve the existing source-sharing rule and no-recall/reparse flags.
        // SAFETY: metadata owns a valid handle; successful ReOpenFile returns
        // a new owned handle, while INVALID_HANDLE_VALUE must not be adopted.
        let raw = unsafe { ReOpenFile(metadata.as_raw_handle(), 0x80000000, 1, NO_RECALL_REPARSE) };
        if raw as isize == -1 {
            return Err(busy(io::Error::last_os_error()));
        }
        let file = unsafe { File::from_raw_handle(raw) };
        let observation = observe_file(&file).map_err(busy)?;
        if observation != before {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows source changed while opening",
            ));
        }
        Ok(Self { file, observation })
    }

    /// An observation only: verify the registered signed version separately.
    pub(crate) fn observation(&self) -> Observation {
        self.observation
    }

    /// Exact bytes at an explicit offset; no unbounded allocation. The
    /// exclusive mutable borrow protects the private handle's file position
    /// even on filesystems where Windows seek_read updates it.
    pub(crate) fn read_exact_at(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let size = u64::try_from(self.observation.size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid source size"))?;
        let end = offset.checked_add(length as u64);
        if length == 0 || length > MAX_PIECE || end.is_none_or(|end| end > size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid piece range",
            ));
        }
        let mut bytes = vec![0; length];
        let mut read = 0;
        while read < length {
            if observe_file(&self.file).map_err(busy)? != self.observation {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows source changed before reading",
                ));
            }
            match self
                .file
                .seek_read(&mut bytes[read..], offset + read as u64)
            {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete Windows source piece",
                    ))
                }
                Ok(amount) => read += amount,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(busy(error)),
            }
        }
        if observe_file(&self.file).map_err(busy)? != self.observation {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows source changed during reading",
            ));
        }
        Ok(bytes)
    }
}
