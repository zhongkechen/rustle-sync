// SPDX-License-Identifier: MPL-2.0

//! Standalone native probe of the product's storage primitives. The daemon
//! itself must stay disabled until its remaining Unix porting work is done.

#[path = "../../rust/src/storage_lock.rs"]
mod storage_lock;
#[cfg(windows)]
#[path = "../../rust/src/windows_browse.rs"]
mod windows_browse;
#[cfg(windows)]
#[path = "../../rust/src/windows_file_io.rs"]
mod windows_file_io;
#[path = "../../rust/src/windows_identity.rs"]
mod windows_identity;
#[cfg(windows)]
#[path = "../../rust/src/windows_install.rs"]
mod windows_install;
#[cfg(windows)]
#[path = "../../rust/src/windows_names.rs"]
mod windows_names;
#[cfg(windows)]
#[path = "../../rust/src/folder/windows_paths.rs"]
mod windows_paths;

use std::io::{self, BufRead, Read, Write};
use std::path::Path;

fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let mode = args.get(1).and_then(|arg| arg.to_str()).unwrap_or("");
    #[cfg(windows)]
    if mode == "browse-drives" {
        match windows_browse::local_drive_roots() {
            Ok(roots) => roots.iter().for_each(|root| println!("{root}")),
            Err(error) => {
                eprintln!("drive browse refused: {error}");
                std::process::exit(4);
            }
        }
        return;
    }
    #[cfg(windows)]
    if mode == "browse" {
        let root = args[3].to_str().unwrap();
        let excluded: Vec<String> = args[4..]
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect();
        match windows_browse::browse(args[2].to_str().unwrap(), root, &excluded) {
            Ok((path, available, read, write, exec, rows)) => {
                println!(
                    "{path}\t{available}\t{}\t{}\t{}",
                    read as u8, write as u8, exec as u8
                );
                for (kind, name, path) in rows {
                    println!("{kind}\t{name}\t{path}");
                }
            }
            Err(error) => {
                eprintln!("directory browse refused: {error}");
                std::process::exit(4);
            }
        }
        return;
    }
    if mode == "root-token" {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            let parts: Vec<_> = line.split_whitespace().collect();
            let mut id = [0; 16];
            for (index, pair) in parts[2].as_bytes().chunks_exact(2).enumerate() {
                id[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            println!(
                "{}",
                windows_identity::root_token(parts[0], parts[1].parse().unwrap(), id)
                    .unwrap_or_else(|_| "unknown".to_owned())
            );
        }
        return;
    }
    #[cfg(windows)]
    if mode == "root-observe" || mode == "root-verify" || mode == "root-hold" {
        let expected = args.get(3).and_then(|arg| arg.to_str());
        match windows_identity::open_root(Path::new(&args[2]), expected) {
            Ok((_pinned, token)) => {
                println!("{token}");
                io::stdout().flush().unwrap();
                if mode == "root-hold" {
                    io::stdin().read_exact(&mut [0u8]).unwrap();
                }
            }
            Err(error) => {
                eprintln!("root refused: {error}");
                std::process::exit(4);
            }
        }
        return;
    }
    if mode == "source-policy" {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            let parts: Vec<_> = line.split_whitespace().collect();
            println!(
                "{}",
                windows_identity::source_policy(
                    parts[0].parse().unwrap(),
                    parts[1].parse().unwrap()
                )
            );
        }
        return;
    }
    if mode == "project" {
        let rows = io::stdin().lock().lines();
        for line in rows {
            let line = line.unwrap();
            let parts: Vec<_> = line.split_whitespace().collect();
            let volume = parts[0].parse().unwrap();
            let mut id = [0u8; 16];
            for (index, pair) in parts[1].as_bytes().chunks_exact(2).enumerate() {
                id[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            let size = parts[2].parse().unwrap();
            let modified = parts[3].parse().unwrap();
            let changed = parts[4].parse().unwrap();
            match windows_identity::v1_stamp(volume, id, size, modified, changed) {
                Ok(stamp) => println!("{stamp:?}"),
                Err(_) => println!("unknown"),
            }
        }
        return;
    }
    #[cfg(windows)]
    if mode == "observe" {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x00200000)
            .open(Path::new(&args[2]))
            .unwrap();
        let observation = windows_identity::observe_file(&file).unwrap();
        let id: String = observation.id.iter().map(|b| format!("{b:02x}")).collect();
        let stamp = observation
            .v1_stamp()
            .map(|stamp| format!("{stamp:?}"))
            .unwrap_or_else(|_| "null".to_owned());
        println!(
            "[{},\"{}\",{},{},{},{}]",
            observation.volume,
            id,
            observation.size,
            observation.modified,
            observation.changed,
            stamp
        );
        return;
    }
    #[cfg(windows)]
    if mode == "read" || mode == "read-hold" {
        let result = (|| -> io::Result<()> {
            let mut source = windows_file_io::WindowsFileSource::open(Path::new(&args[2]))?;
            let _pinned = source.observation();
            if mode == "read-hold" {
                println!("opened");
                io::stdout().flush()?;
                io::stdin().read_exact(&mut [0u8])?;
            } else {
                let mut pieces = Vec::new();
                for pair in args[3..].chunks_exact(2) {
                    let offset = pair[0].to_str().unwrap().parse().unwrap();
                    let length = pair[1].to_str().unwrap().parse().unwrap();
                    pieces.push(source.read_exact_at(offset, length)?);
                }
                println!("{pieces:?}");
            }
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("source refused: {error}");
            std::process::exit(match error.kind() {
                io::ErrorKind::WouldBlock => 3,
                io::ErrorKind::Unsupported => 5,
                _ => 4,
            });
        }
        return;
    }
    #[cfg(windows)]
    if mode.starts_with("install") {
        let result = (|| -> io::Result<()> {
            let parent = windows_install::WindowsInstallParent::open(Path::new(&args[2]))?;
            let mut expected = parent.identity();
            if mode == "install-wrong" {
                expected.1[0] ^= 1;
            }
            if mode == "install-hold" {
                println!("pinned");
                io::stdout().flush()?;
                io::stdin().read_exact(&mut [0u8])?;
            }
            let data = vec![0x5a; 1_048_577];
            parent.install_verified(
                expected,
                args[3].to_str().unwrap(),
                args[4].to_str().unwrap(),
                &data,
            )
        })();
        if let Err(error) = result {
            eprintln!("installation refused: {error}");
            std::process::exit(if error.kind() == io::ErrorKind::WouldBlock {
                3
            } else {
                4
            });
        }
        return;
    }
    if mode == "hold" || mode == "once" {
        match storage_lock::lock_storage(Path::new(&args[2])) {
            Ok(_lock) => {
                println!("locked");
                io::stdout().flush().unwrap();
                if mode == "hold" {
                    io::stdin().read_exact(&mut [0u8]).unwrap();
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                eprintln!("occupied");
                std::process::exit(3);
            }
            Err(error) => {
                eprintln!("lock refused: {error}");
                std::process::exit(4);
            }
        }
        return;
    }
    std::process::exit(2);
}
