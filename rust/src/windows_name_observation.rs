// SPDX-License-Identifier: MPL-2.0

//! Read-only ordinary directory name observation. Exact UTF-8 names are not
//! normalized or case-folded. An unobserved spelling is not authorization for
//! deletion, creation or replacement; checked child handles are still needed.

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DirectoryNames {
    pub(crate) case_sensitive: bool,
    pub(crate) names: Vec<Vec<u8>>,
}

impl DirectoryNames {
    pub(crate) fn contains_exact(&self, signed_name: &[u8]) -> bool {
        self.names.iter().any(|name| name == signed_name)
    }
}

#[cfg(windows)]
pub(crate) fn observe(directory: &std::path::Path) -> std::io::Result<DirectoryNames> {
    use std::ffi::c_void;
    use std::fs::{self, OpenOptions};
    use std::io::{Error, ErrorKind};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }

    // No following the final reparse point, and no delete sharing, so the
    // observed directory itself cannot be replaced during this snapshot.
    // This does not prove containment through intermediate ancestors.
    let handle = OpenOptions::new()
        .access_mode(0x80) // FILE_READ_ATTRIBUTES
        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(0x02200000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        .open(directory)?;
    let attrs = handle.metadata()?.file_attributes();
    if attrs & 0x10 == 0 || attrs & 0x400 != 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "not an ordinary directory",
        ));
    }
    let mut flags = 0u32;
    // SAFETY: handle is live; FILE_CASE_SENSITIVE_INFO is one DWORD.
    if unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            23,
            (&mut flags as *mut u32).cast(),
            4,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    if flags & !1 != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "unknown case-sensitivity flags",
        ));
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let name = entry?.file_name();
        let exact = name.to_str().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "directory name cannot be represented as UTF-8",
            )
        })?;
        names.push(exact.as_bytes().to_vec());
    }
    names.sort();
    Ok(DirectoryNames {
        case_sensitive: flags == 1,
        names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_spelling_is_not_unicode_or_case_folded() {
        let observation = DirectoryNames {
            case_sensitive: false,
            names: ["Readme", "café", "𐐷"]
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect(),
        };
        assert!(observation.contains_exact(b"Readme"));
        assert!(!observation.contains_exact(b"README"));
        assert!(observation.contains_exact("café".as_bytes()));
        assert!(!observation.contains_exact("cafe\u{301}".as_bytes()));
        assert!(observation.contains_exact("𐐷".as_bytes()));
    }
}
