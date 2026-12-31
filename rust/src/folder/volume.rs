// SPDX-License-Identifier: MPL-2.0

use std::ffi::{CString, OsStr};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::Result;
use unicode_normalization::UnicodeNormalization;

use super::visible_name;

const PROBE_PREFIX: &str = ".rustle-sync-volume-";
const INTERNAL_NAMES: [&[u8]; 6] = [
    b".sync",
    b".SyncID",
    b".SyncIgnore",
    b".SyncArchive",
    b"transfer_job_commit",
    b"root_acl_entry",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VolumeBehavior {
    pub(crate) case_insensitive: bool,
    pub(crate) unicode_normalizing: bool,
    pub(crate) utf8_only: bool,
    pub(crate) name_max: Option<usize>,
}

impl VolumeBehavior {
    pub(crate) fn folds_names(self) -> bool {
        self.case_insensitive || self.unicode_normalizing
    }

    pub(crate) fn fold_name(self, name: &[u8]) -> Vec<u8> {
        if !self.folds_names() {
            return name.to_vec();
        }
        let Ok(text) = std::str::from_utf8(name) else {
            return if self.case_insensitive {
                name.iter()
                    .map(|byte| {
                        if byte.is_ascii_uppercase() {
                            byte + 32
                        } else {
                            *byte
                        }
                    })
                    .collect()
            } else {
                name.to_vec()
            };
        };
        let mut folded = if self.unicode_normalizing {
            text.nfc().collect::<String>()
        } else {
            text.to_string()
        };
        if self.case_insensitive {
            folded = folded.chars().flat_map(char::to_lowercase).collect();
        }
        folded.into_bytes()
    }

    pub(crate) fn equivalent(self, left: &[u8], right: &[u8]) -> bool {
        left == right || self.folds_names() && self.fold_name(left) == self.fold_name(right)
    }

    pub(crate) fn normalization_only(self, left: &[u8], right: &[u8]) -> bool {
        if left == right || !self.unicode_normalizing {
            return left == right;
        }
        let (Ok(left), Ok(right)) = (std::str::from_utf8(left), std::str::from_utf8(right)) else {
            return false;
        };
        left.nfc().eq(right.nfc())
    }

    pub(crate) fn unrepresentable_path(self, path: &[Vec<u8>]) -> bool {
        self.utf8_only && path.iter().any(|part| std::str::from_utf8(part).is_err())
    }

    /// F components are ASCII Base32, so compare their bytes with NAME_MAX.
    pub(crate) fn encrypted_name_error(self, path: &[Vec<u8>]) -> Option<String> {
        let limit = self.name_max?;
        path.iter().enumerate().find(|(_, part)| part.len() > limit).map(|(index, part)| {
            format!(
                "Cannot store encrypted name: component {} has {} bytes, exceeding destination NAME_MAX={limit}; F replica incomplete, signed remote entry retained",
                index + 1, part.len()
            )
        })
    }

    pub(crate) fn reserved_alias(self, name: &[u8]) -> bool {
        if !visible_name(name) {
            return true;
        }
        if !self.folds_names() {
            return false;
        }
        let folded = self.fold_name(name);
        INTERNAL_NAMES
            .iter()
            .any(|reserved| self.fold_name(reserved) == folded)
            || folded.starts_with(&self.fold_name(b".sync."))
            || folded.starts_with(&self.fold_name(b".rustle-sync-"))
            || folded.ends_with(&self.fold_name(b".!sync"))
            || folded.ends_with(&self.fold_name(b".bts"))
    }
}

pub(crate) fn detect_volume(root: &Path) -> VolumeBehavior {
    let probe = root.join(format!(
        "{PROBE_PREFIX}{}",
        hex::encode(crate::crypto::random::<8>())
    ));
    let name_max = CString::new(root.as_os_str().as_bytes())
        .ok()
        .and_then(|name| {
            // SAFETY: CString supplies a valid NUL-terminated path.
            let limit = unsafe { libc::pathconf(name.as_ptr(), libc::_PC_NAME_MAX) };
            (limit > 0).then_some(limit as usize)
        });
    match probe_volume(&probe) {
        Ok(behavior) => {
            let _ = fs::remove_dir_all(&probe);
            VolumeBehavior {
                name_max,
                ..behavior
            }
        }
        Err(_) => {
            let _ = fs::remove_dir_all(&probe);
            VolumeBehavior {
                name_max,
                ..VolumeBehavior::default()
            }
        }
    }
}

fn probe_volume(probe: &Path) -> Result<VolumeBehavior> {
    fs::create_dir(probe)?;
    fs::write(probe.join("Aa"), b"case")?;
    let listed = list_names(probe).unwrap_or_default();
    let case_insensitive = listed.iter().any(|name| name == b"Aa")
        && probe.join("aa").exists()
        && !listed.iter().any(|name| name == b"aa");
    let nfc: String = "café".nfc().collect();
    let nfd: String = "café".nfd().collect();
    let mut unicode_normalizing = false;
    if nfc != nfd {
        fs::write(probe.join(&nfc), b"unicode")?;
        let listed = list_names(probe).unwrap_or_default();
        unicode_normalizing = listed.iter().any(|name| name == nfc.as_bytes())
            && probe.join(&nfd).exists()
            && !listed.iter().any(|name| name == nfd.as_bytes());
    }
    let utf8_only = match fs::write(probe.join(OsStr::from_bytes(b"utf8-\xff")), b"utf8") {
        Ok(()) => false,
        Err(error) => error.raw_os_error() == Some(libc::EILSEQ),
    };
    Ok(VolumeBehavior {
        case_insensitive,
        unicode_normalizing,
        utf8_only,
        name_max: None,
    })
}

pub(crate) fn list_names(directory: &Path) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory).ok()? {
        let entry = entry.ok()?;
        names.push(entry.file_name().as_encoded_bytes().to_vec());
    }
    Some(names)
}

pub(crate) fn actual_name(
    directory: &Path,
    name: &[u8],
    volume: VolumeBehavior,
) -> Option<Vec<u8>> {
    let names = list_names(directory)?;
    if names.iter().any(|candidate| candidate == name) {
        return Some(name.to_vec());
    }
    if !volume.folds_names() {
        return None;
    }
    let matches: Vec<_> = names
        .into_iter()
        .filter(|candidate| volume.equivalent(candidate, name))
        .collect();
    (matches.len() == 1).then(|| matches[0].clone())
}

pub(crate) fn parent_directory(root: &Path, path: &[Vec<u8>]) -> PathBuf {
    let mut directory = root.to_path_buf();
    if path.len() > 1 {
        for part in &path[..path.len() - 1] {
            directory.push(OsStr::from_bytes(part));
        }
    }
    directory
}

pub(crate) fn display_path(path: &[Vec<u8>]) -> String {
    path.iter()
        .map(|part| String::from_utf8_lossy(part))
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn conflict_message(incoming: &[Vec<u8>], existing: &[Vec<u8>]) -> String {
    format!(
        "Cannot store equivalent names '{}' and '{}' on this volume; both versions were preserved",
        display_path(incoming),
        display_path(existing)
    )
}

pub(crate) fn unrepresentable_message(path: &[Vec<u8>]) -> String {
    format!(
        "Cannot store non-UTF-8 name '{}' on this volume; remote entry was left untouched",
        display_path(path)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_matches_detected_volume_rules() {
        let sensitive = VolumeBehavior::default();
        assert!(!sensitive.equivalent(b"README.md", b"Readme.md"));
        let insensitive = VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: false,
            utf8_only: false,
            name_max: None,
        };
        assert!(insensitive.equivalent(b"README.md", b"Readme.md"));
        assert!(!insensitive.normalization_only(
            "café".nfc().collect::<String>().as_bytes(),
            "café".nfd().collect::<String>().as_bytes()
        ));
        let normalizing = VolumeBehavior {
            case_insensitive: true,
            unicode_normalizing: true,
            utf8_only: true,
            name_max: None,
        };
        let nfc = "café.txt".nfc().collect::<String>();
        let nfd = "café.txt".nfd().collect::<String>();
        assert!(normalizing.equivalent(nfc.as_bytes(), nfd.as_bytes()));
        assert!(normalizing.normalization_only(nfc.as_bytes(), nfd.as_bytes()));
        assert!(normalizing.reserved_alias(b".SYNC"));
        assert!(!sensitive.reserved_alias(b".SYNC"));
        assert!(sensitive.reserved_alias(b".sync"));
        assert!(normalizing.unrepresentable_path(&[b"bad-\xff.txt".to_vec()]));
        assert!(!normalizing.unrepresentable_path(&[b"good.txt".to_vec()]));
        assert!(!sensitive.unrepresentable_path(&[b"bad-\xff.txt".to_vec()]));
    }
}
