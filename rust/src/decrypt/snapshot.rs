// SPDX-License-Identifier: MPL-2.0

//! SQLite stopped-snapshot path and sidecar checks, independent of the daemon.

use std::fs;
use std::io;
use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OpenFlags};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn encode_bytes(uri: &mut String, bytes: &[u8]) {
    use std::fmt::Write;
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to String");
        }
    }
}

#[cfg(unix)]
fn file_uri(path: &Path) -> io::Result<String> {
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from("file:");
    encode_bytes(&mut uri, path.as_os_str().as_bytes());
    Ok(uri)
}

#[cfg(windows)]
fn lexical_windows_path(path: &Path) -> io::Result<String> {
    use std::path::{Component, Prefix};
    let raw = path
        .to_str()
        .ok_or_else(|| invalid("snapshot path is not Unicode"))?;
    let mut components = path.components();
    // Restrict this foundation to ordinary absolute local-drive paths.
    // UNC, device and verbatim names require separate identity handling.
    let drive = match components.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(drive) => drive,
            _ => return Err(invalid("unsupported Windows snapshot location")),
        },
        _ => return Err(invalid("snapshot must be an absolute local-drive path")),
    };
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(invalid("snapshot must be an absolute local-drive path"));
    }
    // Path::components normalizes "."; reject aliases in the original spelling.
    let tail = &raw[3..];
    let mut normalized = format!("{}:/", char::from(drive));
    for part in tail.split(['\\', '/']) {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(*prefix).is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        if part.is_empty()
            || part.ends_with([' ', '.'])
            || reserved
            || part
                .chars()
                .any(|c| c.is_control() || "<>:\"|?*~".contains(c))
        {
            return Err(invalid("unsupported Windows snapshot path component"));
        }
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        normalized.push_str(part);
    }
    Ok(normalized)
}

#[cfg(windows)]
fn check_local_drive(path: &Path) -> io::Result<()> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    let normalized = lexical_windows_path(path)?;
    let drive = [normalized.as_bytes()[0] as u16, 58, 92, 0];
    // SAFETY: NUL-terminated absolute drive root is valid for the call.
    let kind = unsafe { GetDriveTypeW(drive.as_ptr()) };
    if kind != 2 && kind != 3 {
        return Err(invalid(
            "expected a local Windows drive, not a network or unknown drive",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_windows_components(path: &Path) -> io::Result<()> {
    check_local_drive(path)?;
    use std::os::windows::fs::MetadataExt;
    // Reparse-point paths (including junctions) can redirect the database or
    // sidecars outside the stopped snapshot. This check is not a race-proof
    // handle pin; callers still must supply an offline, quiescent snapshot.
    for ancestor in path.ancestors().filter(|p| p.has_root()) {
        // Skip raw drive prefixes; check the drive root itself.
        let metadata = fs::symlink_metadata(ancestor)?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(invalid("snapshot path contains a reparse point"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn file_uri(path: &Path) -> io::Result<String> {
    let normalized = lexical_windows_path(path)?;
    let mut uri = format!("file:///{}:", &normalized[..1]);
    encode_bytes(&mut uri, normalized[2..].as_bytes());
    Ok(uri)
}

/// Read-only Windows offline-tool preflight. The caller must supply all
/// discovered source directories and database paths (including any companion
/// index) before creating staging or output. This is not a concurrent lock:
/// operate only on quiescent stopped snapshots and trusted local paths.
#[cfg(windows)]
pub(crate) fn windows_preflight(
    output: &Path,
    roots: &[&Path],
    databases: &[&Path],
    maps: &[&str],
) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    struct Identity {
        volume: u64,
        file: [u8; 16],
    }

    #[repr(C)]
    #[derive(Default)]
    struct Tag {
        attributes: u32,
        tag: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(handle: *mut c_void) -> u32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            kind: i32,
            out: *mut c_void,
            size: u32,
        ) -> i32;
        fn CompareStringOrdinal(
            left: *const u16,
            left_len: i32,
            right: *const u16,
            right_len: i32,
            ignore_case: i32,
        ) -> i32;
    }

    fn identity(path: &Path, directory: bool) -> io::Result<Identity> {
        use std::os::windows::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_attributes() & 0x005c1400 != 0
            || if directory {
                !meta.is_dir()
            } else {
                !meta.is_file()
            }
        {
            return Err(invalid("unsupported snapshot path type or reparse point"));
        }
        let handle = fs::OpenOptions::new()
            .access_mode(0x80) // FILE_READ_ATTRIBUTES
            .share_mode(7)
            .custom_flags(0x02300000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT | OPEN_NO_RECALL
            .open(path)?;
        // Verify the opened object's type and policy too, not just the pathname.
        let observed = handle.metadata()?;
        if observed.file_attributes() & 0x005c1400 != 0
            || if directory {
                !observed.is_dir()
            } else {
                !observed.is_file()
            }
        {
            return Err(invalid("unsupported snapshot handle type or reparse point"));
        }
        let mut tag = Tag::default();
        // SAFETY: the file owns the native handle while this matching output
        // buffer receives FileAttributeTagInfo.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle(),
                9,
                (&mut tag as *mut Tag).cast(),
                std::mem::size_of::<Tag>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if tag.attributes & 0x005c1400 != 0
            || tag.tag != 0
            || (tag.attributes & 0x10 != 0) != directory
            || unsafe { GetFileType(handle.as_raw_handle()) } != 1
        {
            return Err(invalid("unsupported snapshot handle type or reparse point"));
        }
        let mut id = Identity::default();
        // SAFETY: query FileIdInfo into a matching repr(C) buffer while
        // the owned native handle is open.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle(),
                18,
                (&mut id as *mut Identity).cast(),
                std::mem::size_of::<Identity>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if id.volume == 0 || id.file == [0; 16] {
            return Err(invalid("unknown snapshot path identity"));
        }
        Ok(id)
    }

    // Identity of terminal entry followed by every ancestor directory.
    // A drive alias (e.g. SUBST), case variation or long/short spelling
    // resolving to an identical native object cannot evade overlap detection.
    fn chain(
        path: &Path,
        directory: bool,
        absent: bool,
    ) -> io::Result<(Option<Identity>, Vec<Identity>)> {
        check_local_drive(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing snapshot path parent"))?;
        let parents: Vec<_> = parent.ancestors().filter(|p| p.has_root()).collect();
        let ancestors = parents
            .into_iter()
            .rev()
            .map(|p| identity(p, true))
            .collect::<io::Result<Vec<_>>>()?;
        let terminal = match identity(path, directory) {
            Ok(id) => Some(id),
            Err(error) if absent && error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok((terminal, ancestors))
    }

    type Chain = (Option<Identity>, Vec<Identity>);
    fn overlaps(a: &Chain, b: &Chain) -> bool {
        a.0.is_some_and(|id| b.0 == Some(id) || b.1.contains(&id))
            || b.0.is_some_and(|id| a.1.contains(&id))
    }

    fn same_spelling(left: &str, right: &str) -> io::Result<bool> {
        let left: Vec<u16> = left.encode_utf16().collect();
        let right: Vec<u16> = right.encode_utf16().collect();
        let left_len = i32::try_from(left.len()).map_err(|_| invalid("snapshot path too long"))?;
        let right_len =
            i32::try_from(right.len()).map_err(|_| invalid("snapshot path too long"))?;
        // SAFETY: both buffers and checked lengths remain valid for the call.
        let result =
            unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) };
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result == 2)
        }
    }

    let dest = chain(output, true, true)?;
    if dest.0.is_some() && fs::read_dir(output)?.next().is_some() {
        return Err(invalid("output directory must be new or empty"));
    }
    for root in roots {
        if overlaps(&dest, &chain(root, true, false)?) {
            return Err(invalid("source and output paths overlap"));
        }
    }
    let mut db_ids = Vec::new();
    for path in databases {
        let db = chain(path, false, false)?;
        if overlaps(&dest, &db) || db_ids.contains(&db.0) {
            return Err(invalid("source database and output overlap or alias"));
        }
        ensure_stopped(path)?;
        db_ids.push(db.0);
    }
    let mut old_paths: Vec<String> = Vec::new();
    let mut new_roots: Vec<Chain> = Vec::new();
    for mapping in maps {
        let (old, new) = mapping
            .split_once('=')
            .ok_or_else(|| invalid("invalid --map OLD=NEW"))?;
        let old = lexical_windows_path(Path::new(old))?;
        for prior in &old_paths {
            if same_spelling(prior, &old)? {
                return Err(invalid("duplicate --map OLD path"));
            }
        }
        let target = chain(Path::new(new), true, false)?;
        if overlaps(&dest, &target) || new_roots.iter().any(|prior| overlaps(prior, &target)) {
            return Err(invalid("mapped roots overlap or alias"));
        }
        old_paths.push(old);
        new_roots.push(target);
    }
    Ok(())
}

pub(crate) fn ensure_stopped(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        lexical_windows_path(path)?;
        check_windows_components(path)?;
    }
    if !path.is_file() {
        return Err(invalid("replica database does not exist"));
    }
    for suffix in ["-wal", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(invalid("snapshot sidecar contains a reparse point"));
                    }
                }
                if !metadata.is_file() || metadata.len() != 0 {
                    return Err(invalid(
                        "database has pending SQLite state; use a clean stopped snapshot",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn readonly_uri(path: &Path) -> io::Result<String> {
    let mut uri = file_uri(path)?;
    ensure_stopped(path)?;
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

pub(crate) fn open(path: &Path) -> Result<Connection> {
    let uri = readonly_uri(path)?;
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_sqlite_main_companion_are_readonly_and_movable() {
        // The hosted Windows TEMP can use a short-name alias, which the
        // production reader deliberately rejects. Use an actual checkout path
        // rather than weakening the alias policy or canonicalizing the fixture.
        #[cfg(windows)]
        let temporary = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        #[cfg(not(windows))]
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("space # % 雪");
        fs::create_dir(&root).unwrap();
        let main = root.join("share # %.db");
        let companion = main.with_extension("files.db");
        for (path, number) in [(&main, 1), (&companion, 2)] {
            let db = Connection::open(path).unwrap();
            db.execute_batch("CREATE TABLE sample(n INTEGER)").unwrap();
            db.execute("INSERT INTO sample VALUES (?)", [number])
                .unwrap();
        }
        let before: Vec<_> = [&main, &companion]
            .into_iter()
            .map(|p| fs::read(p).unwrap())
            .collect();
        for (path, number) in [(&main, 1), (&companion, 2)] {
            let db = open(path).unwrap();
            let actual: i64 = db
                .query_row("SELECT n FROM sample", [], |row| row.get(0))
                .unwrap();
            assert_eq!(actual, number);
            assert!(db.execute("DELETE FROM sample", []).is_err());
        }
        assert_eq!(fs::read(&main).unwrap(), before[0]);
        assert_eq!(fs::read(&companion).unwrap(), before[1]);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        for suffix in ["-wal", "-journal"] {
            let mut sidecar = main.as_os_str().to_owned();
            sidecar.push(suffix);
            fs::write(&sidecar, b"pending").unwrap();
            assert!(open(&main).is_err());
            assert_eq!(fs::read(&sidecar).unwrap(), b"pending");
            fs::remove_file(&sidecar).unwrap();
            fs::create_dir(&sidecar).unwrap();
            assert!(open(&main).is_err());
            fs::remove_dir(&sidecar).unwrap();
        }
        assert_eq!(fs::read(&main).unwrap(), before[0]);
        fs::rename(&root, temporary.path().join("moved")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn native_preflight_refuses_aliases_maps_and_pending_companion() {
        let temp = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let source = temp.path().join("source # % 雪");
        let mapped = temp.path().join("mapped");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&mapped).unwrap();
        let main = source.join("share # %.db");
        let companion = main.with_extension("files.db");
        for p in [&main, &companion] {
            let db = Connection::open(p).unwrap();
            db.execute_batch("CREATE TABLE sample(n); INSERT INTO sample VALUES (7);")
                .unwrap();
        }
        let before = [fs::read(&main).unwrap(), fs::read(&companion).unwrap()];
        let output = temp.path().join("output");
        let map = format!(r"C:\old share={}", mapped.display());
        let plan = |out: &Path, dbs: &[&Path], maps: &[&str]| {
            windows_preflight(out, &[&source], dbs, maps)
        };
        plan(&output, &[&main, &companion], &[&map]).unwrap();
        for p in [&main, &companion] {
            assert_eq!(
                open(p)
                    .unwrap()
                    .query_row("SELECT n FROM sample", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                7
            );
        }
        let case_alias = temp.path().join("SOURCE # % 雪").join("new");
        assert!(plan(&case_alias, &[&main, &companion], &[])
            .unwrap_err()
            .to_string()
            .contains("overlap"));
        assert!(plan(&source.join("new"), &[&main], &[]).is_err());
        let dupe = format!(r"c:/OLD SHARE={}", source.display());
        assert!(plan(&output, &[&main], &[&map, &dupe])
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
        let unsafe_map = format!(r"C:\new old={}", output.display());
        assert!(plan(&output, &[&main], &[&unsafe_map]).is_err());
        let alias = source.join("hardlink.db");
        fs::hard_link(&main, &alias).unwrap();
        assert!(plan(&output, &[&main, &alias], &[])
            .unwrap_err()
            .to_string()
            .contains("alias"));
        fs::remove_file(&alias).unwrap();
        let pending = companion.with_file_name(format!(
            "{}-wal",
            companion.file_name().unwrap().to_str().unwrap()
        ));
        fs::write(&pending, b"pending").unwrap();
        assert!(plan(&output, &[&main, &companion], &[]).is_err());
        assert_eq!(fs::read(&pending).unwrap(), b"pending");
        assert_eq!(fs::read(&main).unwrap(), before[0]);
        assert_eq!(fs::read(&companion).unwrap(), before[1]);
        assert!(!output.exists());
        assert!(!case_alias.exists());
        let existing = temp.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::write(existing.join("keep"), b"keep destination").unwrap();
        assert!(plan(&existing, &[&main, &companion], &[]).is_err());
        assert_eq!(
            fs::read(existing.join("keep")).unwrap(),
            b"keep destination"
        );
        fs::rename(&source, temp.path().join("moved")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn local_drive_uri_encodes_sqlite_metacharacters() {
        assert_eq!(
            file_uri(Path::new(r"C:\data # %\雪.db")).unwrap(),
            "file:///C:/data%20%23%20%25/%E9%9B%AA.db"
        );
        for bad in [
            r"C:relative.db",
            r"\rooted.db",
            r"\\server\share\db",
            r"\\?\C:\db",
            r"C:\a\..\b",
            r"C:\a\.\b",
            r"C:\A~1\b",
            r"C:\a\NUL.db",
            r"C:\a\b.db:stream",
            r"C:\a\b.",
        ] {
            assert!(file_uri(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_uri_preserves_raw_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/a # %\xff.db"));
        assert_eq!(file_uri(path).unwrap(), "file:/tmp/a%20%23%20%25%FF.db");
    }
}
