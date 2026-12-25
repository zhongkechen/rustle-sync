// SPDX-License-Identifier: MPL-2.0

//! One-shot operations against authenticated standard-share peers.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};

use crate::bencode::{bytes, dict, int, Value};
use crate::crypto::{
    generate_peer_id, path_value, read_path, safe_link, sha1, RelativePath, ShareKey,
};
use crate::folder::{
    now, read_marker_file, save, stamp, visible_name, Folder, OpenDirectory, Preferences, Stamp,
    StreamRules, Tree,
};
use crate::peer::{Published, Session};
use crate::rate::Rates;
use crate::transfer::{content_hash, make_info};
use crate::wire::{PeerId, Stream, Tunnel};

pub(crate) mod docker;

/// Arguments for the direct peer CLI.
#[derive(Args)]
pub struct Direct {
    #[arg(long)]
    peer: String,
    #[arg(long)]
    key_file: PathBuf,
    #[arg(long)]
    peer_id_file: Option<PathBuf>,
    #[arg(long)]
    docker_network: Option<String>,
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// List the peer's signed directory snapshot.
    List {
        #[arg(long)]
        all: bool,
    },
    /// Download the peer's live directory snapshot.
    Pull {
        output: PathBuf,
        #[arg(long)]
        delete: bool,
        #[arg(long)]
        cache: Option<PathBuf>,
    },
    /// Download one file, reusing verified pieces from previous attempts.
    Resume {
        name: String,
        output: PathBuf,
        cache: PathBuf,
        #[arg(long = "fallback-peer")]
        fallback: Vec<String>,
    },
    /// Publish a regular file, symlink, or directory.
    Publish {
        source: PathBuf,
        #[arg(long)]
        remote_path: Option<String>,
        #[arg(long)]
        replace: bool,
    },
    /// Send signed deletion records.
    Delete {
        path: String,
        #[arg(long)]
        recursive: bool,
    },
}

fn peer_id(path: Option<&Path>) -> Result<PeerId> {
    let Some(path) = path else {
        return Ok(generate_peer_id());
    };
    match fs::symlink_metadata(path) {
        Ok(status) => {
            ensure!(
                status.is_file() && status.len() <= 128,
                "invalid peer ID file"
            );
            let bytes = fs::read(path)?;
            if bytes.len() == 20 {
                return Ok(bytes.try_into().unwrap());
            }
            let data = hex::decode(std::str::from_utf8(&bytes)?.trim())?;
            data.try_into()
                .map_err(|_| anyhow::anyhow!("invalid peer ID length"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let id = generate_peer_id();
            let parent = path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::create_dir_all(parent)?;
            save(
                &parent.join(path.file_name().context("invalid peer ID path")?),
                hex::encode(id).as_bytes(),
            )?;
            Ok(id)
        }
        Err(error) => Err(error.into()),
    }
}

fn relative(value: &str) -> Result<RelativePath> {
    let parts: RelativePath = value
        .as_bytes()
        .split(|&byte| byte == b'/')
        .map(<[u8]>::to_vec)
        .collect();
    ensure!(
        (1..=32).contains(&parts.len()) && parts.iter().all(|part| visible_name(part)),
        "invalid relative share path"
    );
    Ok(parts)
}

fn session(
    address: &str,
    id: PeerId,
    folder: Arc<Folder>,
    network: Option<&str>,
) -> Result<Session> {
    let stream = if let Some(network) = network {
        Stream::Docker(docker::DockerStream::connect(network, address)?)
    } else {
        let mut error = None;
        let mut socket = None;
        for address in address.to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, Duration::from_secs(5)) {
                Ok(stream) => {
                    socket = Some(stream);
                    break;
                }
                Err(failed) => error = Some(failed),
            }
        }
        match socket {
            Some(socket) => Stream::Tcp(socket),
            None => return Err(anyhow::anyhow!(error.context("peer has no TCP address")?)),
        }
    };
    let tunnel = Tunnel::connect(stream, id, &folder.key.share, folder.credential())?;
    let mut session = Session::new(
        tunnel,
        folder,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Rates::new(0, 0)?),
    );
    session.one_shot();
    Ok(session)
}

fn folder(root: &Path, cache: &Path, key: ShareKey, id: PeerId) -> Result<Arc<Folder>> {
    fs::create_dir_all(root)?;
    let root = root.canonicalize()?;
    fs::create_dir_all(cache)?;
    let state_name = hex::encode(sha1(&[&key.share, root.as_os_str().as_bytes()]));
    Ok(Arc::new(Folder::new(
        root,
        key,
        cache.join(format!("cli-{state_name}")),
        id,
        true,
        Preferences {
            overwrite: true,
            deletetotrash: false,
            ..Preferences::default()
        },
    )?))
}

// Match Python's quoted UTF-8 path with surrogateescape.
// In particular, invalid UTF-8 bytes must not collide with a real U+FFFD,
// and tabs, newlines, controls and quotes must not create extra columns.
fn quoted_name(raw: &[u8]) -> String {
    let quote = if raw.contains(&b'\'') && !raw.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                c if c == quote => {
                    out.push('\\');
                    out.push(c);
                }
                c if matches!(c as u32, 0..=0x1f | 0x7f..=0xa0 | 0xad | 0x61c | 0x1680 | 0x180e | 0x2000..=0x200f | 0x2028..=0x202f | 0x205f..=0x206f | 0x3000 | 0xfeff) => {
                    if c as u32 <= 0xff {
                        write!(out, "\\x{:02x}", c as u32).unwrap();
                    } else {
                        write!(out, "\\u{:04x}", c as u32).unwrap();
                    }
                }
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            write!(out, "\\udc{byte:02x}").unwrap();
        }
    }
    out.push(quote);
    out
}

/// Run a direct peer operation.
pub fn run(args: Direct) -> Result<()> {
    let key = ShareKey::parse(&fs::read_to_string(&args.key_file)?)?;
    let peer = peer_id(args.peer_id_file.as_deref())?;
    let scratch = tempfile::Builder::new().prefix("rustle-cli-").tempdir()?;
    match args.command {
        Operation::List { all } => {
            let folder = folder(scratch.path(), scratch.path(), key, peer)?;
            let tree = session(
                &args.peer,
                peer,
                Arc::clone(&folder),
                args.docker_network.as_deref(),
            )?
            .snapshot()?;
            // Sort by the complete logical byte path, not by encrypted wire
            // names or component order. Both CLIs use this same order.
            let mut rows = Vec::new();
            for entry in tree.entries.values() {
                let main = folder.key.logical(entry.field("main")?)?;
                let (kind, state) = (main.num("type")?, main.num("state")?);
                if !matches!(state, 1 | 2) || !matches!(kind, 1 | 2 | 3 | 5) {
                    continue;
                }
                if !all && (kind != 1 || state != 1) {
                    continue;
                }
                let path = read_path(main.field("path")?)?.join(&b'/');
                let name = quoted_name(&path);
                let size = main.number_or("size", 0)?;
                let have = entry.number_or("have", 0)?;
                let pieces = main.number_or("npieces", 0)?;
                let row = if all {
                    if kind == 3 {
                        main.data("link")
                            .context("Symbolic link manifest is missing link target")?;
                    }
                    let kind = match kind {
                        1 => "file",
                        2 => "dir",
                        3 => "symlink",
                        5 => "xattr",
                        _ => unreachable!(),
                    };
                    let state = if state == 1 { "live" } else { "deleted" };
                    let suffix = main
                        .get("link")
                        .map(|link| {
                            Ok::<_, anyhow::Error>(format!("\t-> {}", quoted_name(link.bytes()?)))
                        })
                        .transpose()?
                        .unwrap_or_default();
                    format!("{kind}\t{state}\t{name}\t{size}\t{have}/{pieces}{suffix}")
                } else {
                    format!("{name}\t{size}\t{have}/{pieces}")
                };
                rows.push((path, row));
            }
            rows.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            for (_, row) in rows {
                println!("{row}");
            }
        }
        Operation::Pull {
            output,
            delete,
            cache,
        } => {
            let key = ShareKey::parse(&key.read_key())?;
            let folder = folder(
                &output,
                cache.as_deref().unwrap_or(scratch.path()),
                key,
                peer,
            )?;
            let mut link = session(
                &args.peer,
                peer,
                Arc::clone(&folder),
                args.docker_network.as_deref(),
            )?;
            let tree = link.snapshot()?;
            let mut selected = Vec::new();
            for entry in tree.entries.into_values() {
                if entry.field("main")?.num("state")? == 1 || delete {
                    selected.push(entry);
                }
            }
            link.apply(selected)?;
        }
        Operation::Resume {
            name,
            output,
            cache,
            fallback,
        } => {
            let key = ShareKey::parse(&key.read_key())?;
            let folder = folder(&output, &cache, key, peer)?;
            let expected = relative(&name)?;
            let wire = folder.key.wire_path(&expected);
            let mut version = None;
            let mut failure = None;
            for server in std::iter::once(args.peer).chain(fallback) {
                let result = (|| {
                    let mut link = session(
                        &server,
                        peer,
                        Arc::clone(&folder),
                        args.docker_network.as_deref(),
                    )?;
                    let tree = link.snapshot()?;
                    let entry = tree
                        .entries
                        .get(&wire)
                        .context("peer has no matching file")?;
                    let logical = folder.key.logical(entry.field("main")?)?;
                    ensure!(
                        logical.num("type")? == 1 && logical.num("state")? == 1,
                        "remote entry is not a live file"
                    );
                    let signature = entry.data("sig")?;
                    if let Some(version) = &version {
                        ensure!(
                            version == signature,
                            "fallback peer has a different signed version"
                        );
                    } else {
                        version = Some(signature.to_vec());
                    }
                    link.apply([entry.clone()])?;
                    ensure!(
                        folder.materialized(&wire, signature)?,
                        "peer did not deliver the complete file"
                    );
                    Ok(())
                })();
                match result {
                    Ok(()) => return Ok(()),
                    Err(error) => failure = Some(error),
                }
            }
            return Err(failure.context("no usable peer")?);
        }
        Operation::Publish {
            source,
            remote_path,
            replace,
        } => {
            ensure!(
                key.signer.is_some(),
                "publishing requires a read/write share key"
            );
            let folder = folder(scratch.path(), scratch.path(), key, peer)?;
            let mut link = session(
                &args.peer,
                peer,
                Arc::clone(&folder),
                args.docker_network.as_deref(),
            )?;
            let tree = link.snapshot()?;
            // Only a directory publication uses the source root's StreamsList.
            // A standalone regular file or symlink does not opt into streams.
            let streams = if source.is_dir() && !source.is_symlink() {
                StreamRules::read(&OpenDirectory::root(&source)?)?
            } else {
                StreamRules::default()
            };
            let mut plan = Publication {
                key: &folder.key,
                tree: &tree,
                entries: BTreeMap::new(),
                streams,
                peer,
                replace,
            };
            // Directories and regular files both default to their source
            // basename. Visiting the directory itself also publishes empty
            // directories and applies the same destination conflict checks.
            let mut path = match remote_path {
                Some(value) => relative(&value)?,
                None => vec![source
                    .file_name()
                    .context("source needs a filename")?
                    .as_bytes()
                    .to_vec()],
            };
            for depth in 1..path.len() {
                plan.directory(path[..depth].to_vec(), 0o755, now())?;
            }
            plan.visit(&source, &mut path, true)?;
            link.publish(plan.entries)?;
        }
        Operation::Delete { path, recursive } => {
            ensure!(
                key.signer.is_some(),
                "deletion requires a read/write share key"
            );
            let folder = folder(scratch.path(), scratch.path(), key, peer)?;
            let mut link = session(
                &args.peer,
                peer,
                Arc::clone(&folder),
                args.docker_network.as_deref(),
            )?;
            let tree = link.snapshot()?;
            let wire = folder.key.wire_path(&relative(&path)?);
            let target = tree
                .entries
                .get(&wire)
                .context("remote path does not exist")?;
            let main = folder.key.logical(target.field("main")?)?;
            ensure!(main.num("state")? == 1, "remote path is already deleted");
            let kind = main.num("type")?;
            let mut removed = BTreeMap::new();
            for (path, old) in tree
                .entries
                .iter()
                .filter(|(candidate, _)| candidate.starts_with(&wire))
            {
                let mut main = folder.key.logical(old.field("main")?)?;
                if main.num("state")? != 1 || (path != &wire && kind != 2 && main.num("type")? != 5)
                {
                    continue;
                }
                ensure!(
                    path == &wire || kind != 2 || recursive,
                    "directory is not empty; use --recursive"
                );
                stamp_version(&mut main, Some(old.field("main")?), peer)?;
                main.put("state", int(2));
                removed.insert(
                    path.clone(),
                    Published {
                        entry: folder.key.sign(main)?,
                        source: None,
                    },
                );
            }
            link.publish(removed)?;
        }
    }
    Ok(())
}

fn stamp_version(main: &mut Value, old: Option<&Value>, peer: PeerId) -> Result<()> {
    let previous = old.map(|entry| entry.num("time")).transpose()?.unwrap_or(0);
    let time = now().max(
        previous
            .checked_add(1)
            .context("manifest timestamp overflow")?,
    );
    let sequence = match old {
        Some(entry) if entry.data("owner")? == peer => entry
            .number_or("otime", 0)?
            .checked_add(1)
            .context("manifest counter overflow")?,
        _ => 1,
    };
    main.put("owner", bytes(peer));
    main.put("time", Value::Int(time));
    main.put("otime", Value::Int(sequence));
    // Streams have no independent write timestamp in the daemon/Python
    // manifest format. Also discard it when replacing a legacy stream record.
    if main.num("type")? == 5 {
        if let Value::Dict(fields) = main {
            fields.remove(b"write_times".as_slice());
        }
    } else {
        main.put("write_times", int(1));
    }
    Ok(())
}

struct Publication<'a> {
    key: &'a ShareKey,
    tree: &'a Tree,
    entries: BTreeMap<RelativePath, Published>,
    streams: StreamRules,
    peer: PeerId,
    replace: bool,
}

impl Publication<'_> {
    fn directory(&mut self, path: RelativePath, mode: usize, mtime: i64) -> Result<()> {
        self.add(
            path.clone(),
            dict([
                ("path", path_value(&path)),
                ("type", int(2)),
                ("state", int(1)),
                ("perm", int(mode)),
                ("mtime", Value::Int(mtime.max(0))),
            ]),
            None,
        )
    }

    fn visit(&mut self, source: &Path, path: &mut RelativePath, explicit: bool) -> Result<()> {
        ensure!(
            (1..=32).contains(&path.len()) && path.iter().all(|part| visible_name(part)),
            "unsupported source path"
        );
        let status = fs::symlink_metadata(source)?;
        if status.is_dir() {
            self.directory(
                path.clone(),
                (status.mode() & 0o777) as usize,
                status.mtime(),
            )?;
            for item in fs::read_dir(source)? {
                let item = item?;
                let name = item.file_name().as_bytes().to_vec();
                if visible_name(&name) {
                    path.push(name);
                    self.visit(&item.path(), path, false)?;
                    path.pop();
                }
            }
        } else if status.is_symlink() {
            let link = fs::read_link(source)?;
            ensure!(
                safe_link(link.as_os_str().as_bytes()),
                "symbolic link target must be relative"
            );
            self.add(
                path.clone(),
                dict([
                    ("path", path_value(path)),
                    ("type", int(3)),
                    ("state", int(1)),
                    ("link", bytes(link.as_os_str().as_bytes())),
                ]),
                None,
            )?;
        } else if status.is_file() {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                )
                .open(source)?;
            let snapshot = stamp(&status);
            ensure!(
                stamp(&file.metadata()?) == snapshot,
                "source changed during publication"
            );
            let name = source.file_name().context("source needs a filename")?;
            if read_marker_file(&file, name.as_bytes()).is_some() {
                ensure!(
                    !explicit,
                    "Download the file before publishing its placeholder"
                );
                return Ok(());
            }
            let mut main = dict([
                ("path", path_value(path)),
                ("type", int(1)),
                ("state", int(1)),
                ("perm", int((status.mode() & 0o777) as usize)),
                ("mtime", Value::Int(status.mtime().max(0))),
                ("size", int(usize::try_from(snapshot.size)?)),
            ]);
            self.attributes(&file, snapshot, path)?;
            let source = if snapshot.size > 0 {
                let info = make_info(&file, snapshot, self.key)?;
                main.put("hash", bytes(content_hash(&info, self.key)?));
                main.put(
                    "npieces",
                    int(info.data("pieces")?.len() / self.key.digest_size()),
                );
                Some((file, snapshot, info))
            } else {
                None
            };
            self.add(path.clone(), main, source)?;
        } else {
            bail!("source entry is neither a file, directory nor relative symbolic link");
        }
        Ok(())
    }

    fn attributes(&mut self, file: &fs::File, snapshot: Stamp, path: &RelativePath) -> Result<()> {
        // A stream is represented as one additional path component beneath
        // its regular-file parent. Respect the same depth limit as scanning.
        if path.len() >= 32 {
            return Ok(());
        }
        for name in self.streams.selected_names(file)? {
            let Some((source, observed)) = self.streams.publication_source(file, &name)? else {
                continue;
            };
            let mut attribute_path = path.clone();
            attribute_path.push(name);
            let info = make_info(&source, observed, self.key)?;
            let main = dict([
                ("path", path_value(&attribute_path)),
                ("type", int(5)),
                ("state", int(1)),
                ("size", int(usize::try_from(observed.size)?)),
                ("hash", bytes(content_hash(&info, self.key)?)),
                (
                    "npieces",
                    int(info.data("pieces")?.len() / self.key.digest_size()),
                ),
            ]);
            self.add(attribute_path, main, Some((source, observed, info)))?;
        }
        ensure!(
            stamp(&file.metadata()?) == snapshot,
            "source changed during publication"
        );
        Ok(())
    }

    fn add(
        &mut self,
        path: RelativePath,
        mut main: Value,
        source: Option<(fs::File, crate::folder::Stamp, Value)>,
    ) -> Result<()> {
        let wire = self.key.wire_path(&path);
        let previous = self.tree.entries.get(&wire);
        let old = previous.map(|entry| entry.field("main")).transpose()?;
        let kind = main.num("type")?;
        if let Some(previous) = previous {
            let current = self.key.logical(previous.field("main")?)?;
            if current.num("state")? == 1 {
                ensure!(
                    current.num("type")? == kind,
                    "remote entry has a different type"
                );
                if kind == 2 {
                    return Ok(());
                }
                // An identical live symlink does not need an offer, including
                // when its parent directory is being published again.
                if kind == 3 && current.get("link") == main.get("link") {
                    return Ok(());
                }
                ensure!(self.replace, "remote path already exists; use --replace");
                // Mirror the Python publisher: only skip identical payloads
                // when the receiver has the complete version. Incomplete
                // remote copies must still be offered, even with equal hashes.
                if matches!(kind, 1 | 5)
                    && current.get("size") == main.get("size")
                    && current.get("hash") == main.get("hash")
                    && previous.number_or("have", 0)? == main.number_or("npieces", 0)?
                {
                    return Ok(());
                }
            }
        }
        stamp_version(&mut main, old, self.peer)?;
        ensure!(
            self.entries
                .insert(
                    wire,
                    Published {
                        entry: self.key.sign(main)?,
                        source
                    }
                )
                .is_none(),
            "duplicate publication path"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &RelativePath, kind: usize, size: usize, hash: &[u8]) -> Value {
        let mut main = dict([
            ("path", path_value(path)),
            ("type", int(kind)),
            ("state", int(1)),
            ("size", int(size)),
        ]);
        if size > 0 {
            main.put("hash", bytes(hash));
            main.put("npieces", int(1));
        }
        if kind == 1 {
            main.put("perm", int(0o644));
            main.put("mtime", int(123));
        }
        main
    }

    #[test]
    fn list_names_escape_without_collapsing_bytes() {
        assert_eq!(quoted_name(b"note.txt"), "'note.txt'");
        assert_eq!(quoted_name(b"a'b\t"), "\"a'b\\t\"");
        assert_eq!(quoted_name(b"a'b\"c\n\\\x7f"), "'a\\'b\"c\\n\\\\\\x7f'");
        assert_eq!(quoted_name(b"a-\xfe"), r"'a-\udcfe'");
        assert_eq!(quoted_name(b"a-\xff"), r"'a-\udcff'");
        assert_eq!(quoted_name("a-\u{fffd}".as_bytes()), "'a-�'");
        assert_eq!(quoted_name("文😀".as_bytes()), "'文😀'");
        assert_eq!(quoted_name(b"\xf0\x9f"), r"'\udcf0\udc9f'");
        assert_eq!(
            quoted_name("a\u{2028}b\u{202e}".as_bytes()),
            r"'a\u2028b\u202e'"
        );
    }

    #[test]
    fn replacement_offers_only_changed_stream_and_omits_write_times() -> Result<()> {
        for encrypted in [false, true] {
            let key = ShareKey::generate(Some(if encrypted { 3 } else { 2 }), Some(encrypted))?;
            let peer = generate_peer_id();
            let path = vec![b"dir".to_vec(), b"note".to_vec()];
            let stream = [path.clone(), vec![b"user.selected".to_vec()]].concat();
            let unchanged = [path.clone(), vec![b"user.unchanged".to_vec()]].concat();
            let alias = vec![b"dir".to_vec(), b"alias".to_vec()];
            let empty = vec![b"dir".to_vec(), b"empty".to_vec()];
            let partial = vec![b"dir".to_vec(), b"partial".to_vec()];
            let parent = file(&path, 1, 10, &[1; 20]);
            let old_attribute = file(&stream, 5, 6, &[2; 20]);
            let new_attribute = file(&stream, 5, 6, &[3; 20]);
            let other_attribute = file(&unchanged, 5, 6, &[4; 20]);
            let symlink = dict([
                ("path", path_value(&alias)),
                ("type", int(3)),
                ("state", int(1)),
                ("link", bytes(b"note")),
            ]);
            let zero = file(&empty, 1, 0, &[]);
            let incomplete = file(&partial, 1, 10, &[5; 20]);
            let mut entries = BTreeMap::new();
            for (path, main) in [
                (&path, &parent),
                (&stream, &old_attribute),
                (&unchanged, &other_attribute),
                (&alias, &symlink),
                (&empty, &zero),
                (&partial, &incomplete),
            ] {
                let mut main = main.clone();
                stamp_version(&mut main, None, peer)?;
                let mut entry = key.sign(main)?;
                if path == &partial {
                    entry.put("have", int(0));
                }
                entries.insert(key.wire_path(path), entry);
            }
            let tree = Tree::new(entries, &key)?;
            let mut plan = Publication {
                key: &key,
                tree: &tree,
                entries: BTreeMap::new(),
                streams: StreamRules::default(),
                peer,
                replace: true,
            };
            for (path, main) in [
                (&path, parent),
                (&stream, new_attribute),
                (&unchanged, other_attribute),
                (&alias, symlink),
                (&empty, zero),
            ] {
                plan.add(path.clone(), main, None)?;
            }
            assert_eq!(plan.entries.len(), 1);
            let entry = &plan.entries[&key.wire_path(&stream)].entry;
            let main = key.logical(entry.field("main")?)?;
            assert_eq!(main.num("type")?, 5);
            assert_eq!(main.data("hash")?, &[3; 20]);
            assert!(main.get("write_times").is_none());
            assert_eq!(main.num("otime")?, 2);
            // Identical content is not a no-op if the receiver lacks data.
            plan.add(partial.clone(), incomplete, None)?;
            assert_eq!(plan.entries.len(), 2);
            assert!(plan.entries.contains_key(&key.wire_path(&partial)));
        }
        Ok(())
    }
}
