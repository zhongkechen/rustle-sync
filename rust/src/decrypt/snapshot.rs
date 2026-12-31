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
fn check_windows_components(path: &Path) -> io::Result<()> {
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
