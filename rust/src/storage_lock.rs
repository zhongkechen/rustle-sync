// SPDX-License-Identifier: MPL-2.0

//! Mutually exclusive ownership of the existing v1 daemon.lock file.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The caller must establish a private storage directory first. Keep the lock
/// inode/file ID intact and the returned handle open until state is closed.
pub(crate) fn lock_storage(directory: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options
        // FILE_SHARE_READ | FILE_SHARE_WRITE, but not FILE_SHARE_DELETE.
        // Do not follow a final reparse point.
        .share_mode(3)
        .custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    let file = options.open(directory.join("daemon.lock"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular daemon.lock file",
        ));
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileType(handle: *mut c_void) -> u32;
        }
        // SAFETY: File owns the open handle. FILE_TYPE_DISK == 1.
        if unsafe { GetFileType(file.as_raw_handle()) } != 1
            || metadata.file_attributes() & 0x400 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a non-reparse regular daemon.lock disk file",
            ));
        }
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "daemon storage is already in use",
        )),
        Err(TryLockError::Error(error)) => Err(error),
    }
}
