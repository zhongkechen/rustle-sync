// SPDX-License-Identifier: MPL-2.0

//! One-shot operations against authenticated standard-share peers.

use std::collections::BTreeMap;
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
    display_path, now, read_marker_file, save, stamp, visible_name, Folder, OpenDirectory,
    Preferences, Stamp, StreamRules, Tree,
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
            for entry in tree.entries.values() {
                let main = folder.key.logical(entry.field("main")?)?;
                let (kind, live) = (main.num("type")?, main.num("state")? == 1);
                if all || (kind == 1 && live) {
                    let path = display_path(read_path(main.field("path")?)?);
                    println!(
                        "{path}\t{}\t{}",
                        main.number_or("size", 0)?,
                        if live { "live" } else { "deleted" }
                    );
                }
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
            if source.is_dir() && !source.is_symlink() && remote_path.is_none() {
                for child in fs::read_dir(&source)? {
                    let child = child?;
                    let name = child.file_name().as_bytes().to_vec();
                    if visible_name(&name) {
                        plan.visit(&child.path(), &mut vec![name], false)?;
                    }
                }
            } else {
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
            }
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
    main.put("write_times", int(1));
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
        let old = self
            .tree
            .entries
            .get(&wire)
            .map(|entry| entry.field("main"))
            .transpose()?;
        let kind = main.num("type")?;
        if let Some(old) = old {
            let current = self.key.logical(old)?;
            if current.num("state")? == 1 {
                ensure!(
                    current.num("type")? == kind,
                    "remote entry has a different type"
                );
                if kind == 2 {
                    return Ok(());
                }
                ensure!(self.replace, "remote path already exists; use --replace");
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
