// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value as Json};
use tiny_http::Method;

use crate::advanced::{
    entry_digest, entry_id, validate_identity, verify_denial, AclStorage, Advanced, Identity,
    Invitation,
};
use crate::bencode::{bytes, decode, dict, encode, frame, int, Dict, Value};
use crate::crypto::{random, sha1, ShareKey};
use crate::folder::{save, Folder, Preferences};
use crate::wire::{AccessRevoked, Credential, PeerId, Stream, Tunnel};

use super::{
    sqlite_store::{read_disk_preferences, SqliteStore},
    KnownHost, Node, NotFound,
};

struct Share {
    data: Value,
    path: PathBuf,
    address: Option<KnownHost>,
    identity: Arc<Identity>,
    folder: Option<Arc<Folder>>,
    candidates: VecDeque<(SocketAddr, Instant)>,
}

impl Share {
    fn denied(&self) -> bool {
        self.data.number_or("denied", 0).ok() == Some(1)
    }

    fn role(&self) -> &'static str {
        if self.denied() {
            return "denied";
        }
        self.folder
            .as_ref()
            .and_then(|folder| folder.key.advanced.as_ref())
            .map_or("pending", |key| key.role())
    }

    fn discovery_enabled(&self, tracker: bool) -> bool {
        let (option, fallback) = if tracker {
            ("usetracker", 0)
        } else {
            ("searchlan", 1)
        };
        self.data.number_or(option, fallback).ok() == Some(1)
    }

    fn pending_id(&self) -> Option<[u8; 20]> {
        let secret = self
            .data
            .data("secret")
            .ok()
            .filter(|secret| !secret.is_empty())?;
        self.folder.is_none().then(|| sha1(&[secret]))
    }

    fn discovered_hosts(&mut self) -> Vec<KnownHost> {
        let now = Instant::now();
        self.candidates.retain(|(_, expiry)| *expiry > now);
        let count = self.candidates.len().min(2);
        let mut result = Vec::new();
        for _ in 0..count {
            let item = self.candidates.pop_front().expect("queued candidate");
            result.push(KnownHost::from(item.0));
            self.candidates.push_back(item);
        }
        result
    }
}

pub(super) struct Shares {
    storage: PathBuf,
    volume: Option<PathBuf>,
    shares: BTreeMap<String, Share>,
    pending: BTreeSet<String>,
}

impl Shares {
    pub(super) fn load(
        storage: &Path,
        peer: crate::wire::PeerId,
        extended: bool,
        portable: bool,
    ) -> Result<Self> {
        if portable {
            return Self::load_disk(storage, peer, extended);
        }
        let storage = storage.join("advanced");
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&storage)?;
        let mut shares = BTreeMap::new();
        for entry in fs::read_dir(&storage)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            let Some(id) = path.file_stem().and_then(|name| name.to_str()) else {
                continue;
            };
            if path.extension().is_none_or(|ext| ext != "state")
                || id.len() != 32
                || hex::decode(id).is_err()
            {
                continue;
            }
            let data = decode(&fs::read(&path)?)?;
            let share_path = PathBuf::from(std::ffi::OsStr::from_bytes(data.data("path")?));
            let address = data
                .get("host")
                .map(|value| KnownHost::parse(std::str::from_utf8(value.bytes()?)?))
                .transpose()?;
            let identity = Arc::new(Identity::load(data.field("identity")?)?);
            let folder = data
                .get("enrollment")
                .map(|enrollment| -> Result<_> {
                    let pinned = data
                        .get("share")
                        .map(|value| Ok::<[u8; 32], anyhow::Error>(value.bytes()?.try_into()?))
                        .transpose()?;
                    let key = Arc::new(Advanced::load(
                        Arc::clone(&identity),
                        enrollment,
                        pinned,
                        AclStorage::Legacy(storage.join(format!("{id}.acl"))),
                        None,
                    )?);
                    Ok(Arc::new(Folder::new(
                        share_path.clone(),
                        ShareKey::advanced(key),
                        storage.join(format!("{id}.index")),
                        peer,
                        extended,
                        advanced_preferences(),
                    )?))
                })
                .transpose()?;
            shares.insert(
                id.to_owned(),
                Share {
                    data,
                    path: share_path,
                    address,
                    identity,
                    folder,
                    candidates: VecDeque::new(),
                },
            );
        }
        Ok(Self {
            storage,
            volume: None,
            shares,
            pending: BTreeSet::new(),
        })
    }

    fn load_disk(storage: &Path, peer: PeerId, extended: bool) -> Result<Self> {
        let mut result = Self {
            storage: storage.join("advanced"),
            volume: Some(storage.to_path_buf()),
            shares: BTreeMap::new(),
            pending: BTreeSet::new(),
        };
        for (id, cfg, row) in SqliteStore::open(storage)?.advanced_rows()? {
            let path = PathBuf::from(
                cfg["path"]
                    .as_str()
                    .context("missing advanced folder path")?,
            );
            ensure!(
                path.is_absolute() && !result.overlaps(&path),
                "invalid advanced folder path"
            );
            let hosts = cfg
                .get("hosts")
                .cloned()
                .map(serde_json::from_value::<Vec<String>>)
                .transpose()?
                .unwrap_or_default();
            let address = hosts
                .first()
                .map(|host| KnownHost::parse(host))
                .transpose()?;
            let identity = Arc::new(Identity::load_pkcs8(row.field("identity")?)?);
            let owner = row.num("owner")?;
            ensure!(matches!(owner, 0 | 1), "invalid advanced owner flag");
            let mut data = dict([
                ("path", bytes(path.as_os_str().as_bytes())),
                ("identity", identity.private()?),
                ("owner", int(owner as usize)),
                (
                    "searchlan",
                    int(cfg["searchlan"].as_bool().unwrap_or(true) as usize),
                ),
                (
                    "usetracker",
                    int(cfg["usetracker"].as_bool().unwrap_or(false) as usize),
                ),
            ]);
            if let Some(address) = &address {
                data.put("host", bytes(address.format()));
            }
            for (disk, memory) in [
                ("invite", "secret"),
                ("share", "share"),
                ("denied", "denied"),
                ("members", "members"),
                ("invites", "invites"),
            ] {
                if let Some(field) = row.get(disk) {
                    data.put(memory, field.clone());
                }
            }
            let mut folder = None;
            if row.get("root").is_some() {
                let acl = row.field("acl")?;
                let enrollment = dict([
                    ("root_cert", row.field("root")?.clone()),
                    ("access_cert", row.field("access")?.clone()),
                    ("acl", acl.field("entries")?.clone()),
                ]);
                let pinned = row
                    .get("share")
                    .map(|v| Ok::<[u8; 32], anyhow::Error>(v.bytes()?.try_into()?))
                    .transpose()?;
                let advanced = Arc::new(Advanced::load(
                    Arc::clone(&identity),
                    &enrollment,
                    pinned,
                    result.acl_storage(&id),
                    Some((acl.data("hash")?, row.number_or("revoked", 0)? == 1)),
                )?);
                ensure!(
                    (advanced.owner == identity.user) == (owner == 1),
                    "stored advanced owner flag differs from authority"
                );
                folder = Some(Arc::new(result.open_folder(
                    &id,
                    path.clone(),
                    advanced,
                    peer,
                    extended,
                    read_disk_preferences(&cfg)?,
                )?));
                data.put("enrollment", enrollment);
            } else {
                ensure!(owner == 0, "stored advanced owner has no enrollment");
            }
            result.shares.insert(
                id,
                Share {
                    data,
                    path,
                    address,
                    identity,
                    folder,
                    candidates: VecDeque::new(),
                },
            );
        }
        Ok(result)
    }

    fn acl_storage(&self, id: &str) -> AclStorage {
        if let Some(volume) = &self.volume {
            AclStorage::Sqlite {
                volume: volume.clone(),
                folder: id.to_owned(),
            }
        } else {
            AclStorage::Legacy(self.storage.join(format!("{id}.acl")))
        }
    }

    fn open_folder(
        &self,
        id: &str,
        path: PathBuf,
        advanced: Arc<Advanced>,
        peer: PeerId,
        extended: bool,
        prefs: Preferences,
    ) -> Result<Folder> {
        let index = self.storage.join(format!("{id}.index"));
        let key = ShareKey::advanced(advanced);
        if let Some(volume) = &self.volume {
            Folder::new_stored(
                path,
                key,
                index,
                peer,
                extended,
                prefs,
                crate::folder::StoredIndex {
                    state: volume.clone(),
                    id: id.to_owned(),
                },
            )
        } else {
            Folder::new(path, key, index, peer, extended, prefs)
        }
    }

    pub(super) fn overlaps(&self, path: &Path) -> bool {
        self.shares
            .values()
            .any(|share| share.path.starts_with(path) || path.starts_with(&share.path))
    }

    pub(super) fn mounted(&self) -> impl Iterator<Item = Arc<Folder>> + '_ {
        self.shares
            .values()
            .filter_map(|entry| entry.folder.clone())
    }

    pub(super) fn discovery_shares(&self, tracker: bool) -> Vec<(Vec<u8>, bool)> {
        let mut routes = Vec::new();
        for share in self
            .shares
            .values()
            .filter(|share| share.discovery_enabled(tracker))
        {
            if let Some(folders) = share.data.get("invites").and_then(|data| data.map().ok()) {
                routes.extend(folders.keys().cloned().map(|id| (id, true)));
            }
            if let Some(folder) = &share.folder {
                if folder.running() && share.role() != "revoked" {
                    routes.push((folder.key.share.clone(), false));
                }
            } else if tracker {
                routes.extend(share.pending_id().map(|id| (id.to_vec(), true)));
            }
        }
        routes
    }

    fn persist(&self, id: &str, state: &Value) -> Result<()> {
        if let Some(volume) = &self.volume {
            let identity = Identity::load(state.field("identity")?)?;
            let path = std::str::from_utf8(state.data("path")?)?;
            let host = state
                .get("host")
                .map(|value| -> Result<_> { Ok(std::str::from_utf8(value.bytes()?)?) })
                .transpose()?;
            let config = json!({"id": id, "key": "", "path": path,
                "name": Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or(""),
                "hosts": host.into_iter().collect::<Vec<_>>(), "service": false,
                "searchlan": state.number_or("searchlan", 1)? == 1,
                "usetracker": state.number_or("usetracker", 0)? == 1,
            });
            let mut data = dict([
                ("identity", identity.private_pkcs8()?),
                ("owner", state.field("owner")?.clone()),
            ]);
            for (memory, disk) in [
                ("secret", "invite"),
                ("share", "share"),
                ("denied", "denied"),
                ("invites", "invites"),
                ("members", "members"),
            ] {
                if let Some(value) = state.get(memory) {
                    data.put(disk, value.clone());
                }
            }
            if let Some(enrollment) = state.get("enrollment") {
                data.put("root", enrollment.field("root_cert")?.clone());
                data.put("access", enrollment.field("access_cert")?.clone());
                let ordered = enrollment
                    .field("acl")?
                    .list()?
                    .iter()
                    .map(|entry| Ok((entry_id(entry)?, entry.clone())))
                    .collect::<Result<BTreeMap<_, _>>>()?;
                let entries: Vec<_> = ordered.into_values().collect();
                let hashes = entries
                    .iter()
                    .map(entry_digest)
                    .collect::<Result<Vec<_>>>()?
                    .concat();
                data.put(
                    "acl",
                    dict([
                        ("entries", Value::List(entries)),
                        ("hash", bytes(sha1(&[&hashes]))),
                    ]),
                );
            }
            return SqliteStore::open(volume)?.put_advanced_record(id, config, data);
        }
        save(&self.storage.join(format!("{id}.state")), &encode(state))
    }

    fn invite(&self, share: &[u8]) -> Option<(&str, &[u8])> {
        self.shares.iter().find_map(|(id, registration)| {
            let secret = registration
                .data
                .get("invites")?
                .map()
                .ok()?
                .get(share)?
                .bytes()
                .ok()?;
            Some((id.as_str(), secret))
        })
    }
}

fn advanced_preferences() -> Preferences {
    Preferences {
        searchlan: false,
        searchdht: false,
        usetracker: false,
        relay: false,
        ..Preferences::default()
    }
}

impl Node {
    pub(super) fn advanced_discovered(
        self: &Arc<Self>,
        route: &[u8],
        address: SocketAddr,
        remote: PeerId,
        tracker: bool,
    ) {
        if !self.tcp_enabled || self.paused.load(Ordering::Acquire) || remote == self.peer {
            return;
        }
        let mut shares = self.advanced.lock().unwrap();
        let now = Instant::now();
        for (id, share) in shares
            .shares
            .iter_mut()
            .filter(|(_, share)| share.discovery_enabled(tracker))
        {
            if let Some(folder) = &share.folder {
                if folder.key.share == route && folder.running() && share.role() != "revoked" {
                    self.start_contact(id, address.into(), folder, Some(remote));
                }
            } else if share.pending_id().as_ref().is_some_and(|id| id == route) {
                let expiry = now + Duration::from_secs(if tracker { 120 } else { 30 });
                share.candidates.retain(|(_, expiry)| *expiry > now);
                if let Some((_, stamp)) =
                    share.candidates.iter_mut().find(|(old, _)| *old == address)
                {
                    *stamp = expiry;
                } else if share.candidates.len() < 16 {
                    share.candidates.push_back((address, expiry));
                    self.wake_sync();
                }
            }
        }
    }

    pub(super) fn advanced_route(
        &self,
        method: &Method,
        route: &[&str],
        body: Json,
    ) -> Result<Json> {
        if method == &Method::Post && route.is_empty() {
            return self.create_advanced(&body);
        }
        let mut shares = self.advanced.lock().unwrap();
        if method == &Method::Get && route.is_empty() {
            let items: Vec<_> = shares
                .shares
                .iter()
                .map(|(id, share)| {
                    json!({
                        "id": id,
                        "role": share.role(),
                        "name": share.path.file_name().unwrap_or_default().to_string_lossy(),
                        "path": share.path,
                    })
                })
                .collect();
            return Ok(json!({"shares": items}));
        }
        let id = *route.first().ok_or(NotFound)?;
        let share = shares.shares.get(id).ok_or(NotFound)?;
        let folder = share.folder.as_deref();
        let advanced = folder.and_then(|folder| folder.key.advanced.as_ref());
        if method == &Method::Get && route.len() == 1 {
            return Ok(json!({"id": id, "role": share.role()}));
        }
        let folder = folder.context("advanced membership is pending")?;
        let key = advanced.context("missing advanced share key")?;
        ensure!(
            key.owner == key.identity.user,
            "advanced operation requires the owner"
        );
        match (method, &route[1..]) {
            (Method::Post, ["invites"]) => {
                let invite = Invitation {
                    share: key.share,
                    secret: random(),
                };
                let name = folder
                    .root
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy();
                let link = invite.link(&name);
                let mut invites = share.data.field("invites")?.map()?.clone();
                ensure!(invites.len() < 4096, "advanced invitation limit reached");
                invites.insert(invite.id().to_vec(), bytes(invite.secret));
                let mut next = share.data.clone();
                next.put("invites", Value::Dict(invites));
                shares.persist(id, &next)?;
                shares.shares.get_mut(id).expect("registered share").data = next;
                self.wake_sync();
                Ok(json!({"invite": link}))
            }
            (Method::Get, ["requests"]) => {
                let requests: Vec<_> = share
                    .data
                    .field("members")?
                    .map()?
                    .iter()
                    .filter(|(_, value)| {
                        value.get("access_cert").is_none()
                            && value.number_or("denied", 0).ok() != Some(1)
                    })
                    .map(|(user, record)| json!({
                        "id": hex::encode(user),
                        "name": String::from_utf8_lossy(record.data("name").unwrap_or_default()),
                    }))
                    .collect();
                Ok(json!({"requests": requests}))
            }
            (Method::Get, ["members"]) => {
                let members = share
                    .data
                    .field("members")?
                    .map()?
                    .iter()
                    .filter(|(_, record)| record.get("access_cert").is_some())
                    .map(|(user, record)| -> Result<_> {
                        let user = user
                            .as_slice()
                            .try_into()
                            .context("invalid advanced member ID")?;
                        Ok(json!({
                            "id": hex::encode(user),
                            "name": String::from_utf8_lossy(record.data("name")?),
                            "role": key.role_for(&user),
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!({"members": members}))
            }
            (Method::Post, ["members"]) => {
                let member = body["member"]
                    .as_str()
                    .context("missing advanced member ID")?;
                let user = <[u8; 32]>::try_from(hex::decode(member)?)
                    .ok()
                    .context("invalid advanced member ID")?;
                let action = body["action"]
                    .as_str()
                    .context("missing advanced membership action")?;
                let role = match (action, body["role"].as_str()) {
                    ("approve" | "role", Some(role @ ("read" | "write"))) => role,
                    ("deny", _) => "denied",
                    ("revoke", _) => "revoked",
                    _ => bail!("invalid advanced membership change"),
                };
                let mut members = share.data.field("members")?.map()?.clone();
                let record = members
                    .get_mut(user.as_slice())
                    .context("unknown advanced member")?;
                let approve = action == "approve";
                ensure!(
                    record.number_or("denied", 0)? != 1
                        && (approve || action == "deny") == record.get("access_cert").is_none(),
                    "advanced membership change differs from the request state"
                );
                if action == "deny" {
                    record.put("denied", int(1));
                    let mut next = share.data.clone();
                    next.put("members", Value::Dict(members));
                    shares.persist(id, &next)?;
                    shares.shares.get_mut(id).expect("registered share").data = next;
                    return Ok(json!({"member": member}));
                }
                let access =
                    folder.update_advanced_member(user, role, approve.then_some(&*record))?;
                if let Some(access) = access {
                    record.put("access_cert", bytes(access));
                    let mut next = share.data.clone();
                    next.put("members", Value::Dict(members));
                    if shares.volume.is_none() {
                        shares.persist(id, &next)?;
                    }
                    shares.shares.get_mut(id).expect("registered share").data = next;
                }
                Ok(json!({"member": member}))
            }
            _ => Err(NotFound.into()),
        }
    }

    fn create_advanced(&self, body: &Json) -> Result<Json> {
        let path = PathBuf::from(
            body["path"]
                .as_str()
                .context("missing advanced share path")?,
        )
        .canonicalize()?;
        ensure!(
            path.is_dir()
                && path.starts_with(&self.directory)
                && !path.starts_with(&self.storage)
                && !self.storage.starts_with(&path),
            "advanced directory is outside the configured root"
        );
        let invitation = body["invite"]
            .as_str()
            .or(body["link"].as_str())
            .map(Invitation::parse)
            .transpose()?;
        let address = body
            .get("address")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .map(str::trim)
                    .context("expected TCP owner address")
            })
            .transpose()?
            .filter(|host| !host.is_empty())
            .map(KnownHost::parse)
            .transpose()?;
        let flag = |field, default| {
            body.get(field).map_or(Ok(default), |value: &Json| {
                value
                    .as_bool()
                    .context("invalid advanced discovery preference")
            })
        };
        let searchlan = flag("searchlan", true)?;
        let usetracker = flag("usetracker", self.tracker_configured)?;
        ensure!(
            address.is_none() || invitation.is_some(),
            "an owner address requires an invitation"
        );
        ensure!(
            invitation.is_none() || address.is_some() || searchlan || usetracker,
            "provide an owner address or enable LAN or Tracker discovery"
        );
        let registered = self.registered.lock().unwrap();
        let name = registered
            .persisted
            .settings
            .as_ref()
            .context("missing client settings")?
            .name
            .clone();
        ensure!(
            !registered
                .folders
                .values()
                .any(|folder| path.starts_with(&folder.root) || folder.root.starts_with(&path)),
            "advanced directory overlaps a registered folder"
        );
        let mut shares = self.advanced.lock().unwrap();
        ensure!(
            shares.shares.len() < super::MAX_FOLDERS && !shares.overlaps(&path),
            "advanced directory overlaps a registered folder"
        );
        if invitation.is_some() {
            ensure!(
                fs::read_dir(&path)?.next().is_none(),
                "advanced join directory must be empty"
            );
        }
        let id = hex::encode(random::<16>());
        let identity = Arc::new(Identity::create(name.as_bytes())?);
        let mut data = dict([
            ("path", bytes(path.as_os_str().as_bytes())),
            ("identity", identity.private()?),
            ("owner", int(invitation.is_none() as usize)),
            ("searchlan", int(usize::from(searchlan))),
            ("usetracker", int(usize::from(usetracker))),
        ]);
        let folder = if let Some(invite) = invitation {
            data.put("share", bytes(invite.share));
            data.put("secret", bytes(invite.secret));
            if let Some(address) = &address {
                data.put("host", bytes(address.format()));
            }
            None
        } else {
            let enrollment = identity.enroll_owner(self.peer)?;
            let key = Arc::new(Advanced::load(
                Arc::clone(&identity),
                &enrollment,
                None,
                shares.acl_storage(&id),
                None,
            )?);
            data.put("enrollment", enrollment);
            data.put("invites", Value::Dict(Dict::new()));
            data.put("members", Value::Dict(Dict::new()));
            Some(Arc::new(shares.open_folder(
                &id,
                path.clone(),
                key,
                self.peer,
                self.extended_attributes,
                advanced_preferences(),
            )?))
        };
        shares.persist(&id, &data)?;
        shares.shares.insert(
            id.clone(),
            Share {
                data,
                path,
                address,
                identity,
                folder,
                candidates: VecDeque::new(),
            },
        );
        self.wake_sync();
        Ok(json!({"id": id}))
    }

    pub(super) fn invitation_credential(&self, share: &[u8]) -> Option<Credential> {
        let shares = self.advanced.lock().unwrap();
        let (_, secret) = shares.invite(share)?;
        Some(Credential {
            password: secret.to_vec(),
            encrypted: false,
        })
    }

    pub(super) fn serve_invitation(&self, mut tunnel: Tunnel) -> Result<()> {
        let opening = tunnel.receive()?;
        ensure!(
            opening.op == 1 && opening.payload.is_empty(),
            "invalid invitation session opening"
        );
        let channel = opening.channel;
        tunnel.mux(2, channel, &[])?;
        let request = tunnel.read_record(channel)?;
        ensure!(
            request.data("m")? == b"get_access",
            "invalid invitation request"
        );
        let identity = request.field("identity")?;
        let user = validate_identity(identity.data("name")?, identity.field("public_keys")?)?;
        let answer = {
            let mut shares = self.advanced.lock().unwrap();
            let (id, _) = shares.invite(&tunnel.share).context("invitation expired")?;
            let id = id.to_owned();
            let share = &shares.shares[&id];
            let mut members = share.data.field("members")?.map()?.clone();
            if members
                .get(user.as_slice())
                .is_some_and(|record| record.number_or("denied", 0).ok() == Some(1))
            {
                let root = share.data.field("enrollment")?.data("root_cert")?;
                share.identity.denial(root, &tunnel.share, &user)?
            } else if let Some(access) = members
                .get(user.as_slice())
                .and_then(|record| record.get("access_cert"))
            {
                let advanced = share
                    .folder
                    .as_ref()
                    .and_then(|folder| folder.key.advanced.as_ref())
                    .context("advanced owner unavailable")?;
                let enrollment = share.data.field("enrollment")?;
                let status = if advanced.active(&user) {
                    b"approved".as_slice()
                } else {
                    b"revoked".as_slice()
                };
                dict([
                    ("m", bytes(b"access")),
                    ("status", bytes(status)),
                    ("acl", Value::List(advanced.records())),
                    ("root_cert", enrollment.field("root_cert")?.clone()),
                    ("access_cert", access.clone()),
                ])
            } else {
                if !members.contains_key(user.as_slice()) {
                    ensure!(members.len() < 4096, "advanced member limit reached");
                    let mut member = identity.clone();
                    member.put(
                        "tunnel_revocation",
                        int((request.number_or("tunnel_revocation", 0)? == 1) as usize),
                    );
                    members.insert(user.to_vec(), member);
                    let mut next = share.data.clone();
                    next.put("members", Value::Dict(members));
                    shares.persist(&id, &next)?;
                    shares.shares.get_mut(&id).expect("registered share").data = next;
                }
                dict([("m", bytes(b"pending"))])
            }
        };
        tunnel.message(channel, &answer)
    }

    pub(super) fn accept_advanced(&self, socket: TcpStream, share: [u8; 32]) -> Result<()> {
        ensure!(!self.paused.load(Ordering::Acquire), "client is paused");
        let folder = self
            .advanced
            .lock()
            .unwrap()
            .shares
            .values()
            .filter_map(|entry| entry.folder.as_ref())
            .find(|folder| folder.key.share == share)
            .cloned()
            .context("advanced share unavailable")?;
        let key = folder
            .key
            .advanced
            .as_ref()
            .context("advanced credentials unavailable")?;
        let (tls, user) = key.tls(socket, true)?;
        let mut tunnel = Tunnel::secure(
            tls,
            self.peer,
            &share,
            user,
            true,
            !key.active(&user) || key.role() == "revoked",
        )?;
        self.configure_tunnel(&mut tunnel);
        self.sync_session(tunnel, folder, true)
    }

    pub(super) fn connect_advanced(
        &self,
        mut socket: TcpStream,
        folder: &Folder,
    ) -> Result<Tunnel> {
        let key = folder
            .key
            .advanced
            .as_ref()
            .context("advanced credentials unavailable")?;
        let timeout = Some(Duration::from_secs(8));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        socket.write_all(&frame(&dict([("share", bytes(key.share))]))?)?;
        let (tls, user) = key.tls(socket, false)?;
        let tunnel = Tunnel::secure(tls, self.peer, &key.share, user, false, false);
        if user == key.owner
            && tunnel
                .as_ref()
                .err()
                .is_some_and(|error| error.is::<AccessRevoked>())
        {
            key.mark_revoked()?;
        }
        tunnel
    }

    pub(super) fn schedule_advanced(self: &Arc<Self>) {
        let mut shares = self.advanced.lock().unwrap();
        let Shares {
            shares: registered,
            pending,
            ..
        } = &mut *shares;
        for (id, share) in registered {
            if let Some(folder) = &share.folder {
                if let Some(host) = share.address.as_ref().filter(|_| folder.running()) {
                    self.start_contact(id, host.clone(), folder, None);
                }
            } else if !share.denied()
                && pending.len() < super::MAX_CONNECTIONS
                && !pending.contains(id)
            {
                let mut candidates: Vec<_> = share.address.iter().cloned().collect();
                let found = share.discovered_hosts();
                candidates.extend(found.into_iter().filter(|host| {
                    share
                        .address
                        .as_ref()
                        .is_none_or(|address| address.id() != host.id())
                }));
                if candidates.is_empty() {
                    continue;
                }
                pending.insert(id.clone());
                let node = Arc::clone(self);
                let id = id.clone();
                let data = share.data.clone();
                let identity = Arc::clone(&share.identity);
                thread::spawn(move || {
                    for host in candidates {
                        if node.stopping.load(Ordering::Acquire) {
                            break;
                        }
                        match node.poll_invitation(&id, host, &data, Arc::clone(&identity)) {
                            Ok(true) => break,
                            Ok(false) => {}
                            Err(error) => node.log(Err(error)),
                        }
                    }
                    node.advanced.lock().unwrap().pending.remove(&id);
                });
            }
        }
    }

    fn poll_invitation(
        &self,
        id: &str,
        host: KnownHost,
        data: &Value,
        identity: Arc<Identity>,
    ) -> Result<bool> {
        let socket = host
            .addresses()?
            .find_map(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok())
            .context("advanced owner is unreachable")?;
        let secret = data.data("secret")?;
        let pinned = data.data("share")?.try_into()?;
        let mut tunnel = Tunnel::connect(
            Stream::Tcp(socket),
            self.peer,
            &sha1(&[secret]),
            Credential {
                password: secret.to_vec(),
                encrypted: false,
            },
        )?;
        let channel = random::<4>();
        tunnel.mux(1, channel, &[])?;
        let ack = tunnel.receive()?;
        ensure!(
            ack.op == 2 && ack.channel == channel && ack.payload.is_empty(),
            "advanced owner rejected invitation substream"
        );
        tunnel.message(
            channel,
            &dict([
                ("m", bytes(b"get_access")),
                ("version", int(0x03010003)),
                ("tunnel_revocation", int(1)),
                ("identity", identity.public()),
            ]),
        )?;
        let mut reply = tunnel.read_record(channel)?;
        if reply.data("m")? == b"pending" && tunnel.ready(Duration::from_secs(2))? {
            reply = tunnel.read_record(channel)?;
        }
        if reply.data("m")? == b"pending" {
            return Ok(false);
        }
        if reply.data("m")? == b"denied" {
            verify_denial(&reply, data.data("share")?, secret, &identity.user)?;
            let mut shares = self.advanced.lock().unwrap();
            let registration = shares.shares.get(id).ok_or(NotFound)?;
            let mut next = registration.data.clone();
            next.put("denied", int(1));
            next.put("secret", bytes(b""));
            shares.persist(id, &next)?;
            let registration = shares.shares.get_mut(id).expect("registered share");
            registration.data = next;
            registration.candidates.clear();
            self.wake_sync();
            return Ok(true);
        }
        ensure!(
            reply.data("m")? == b"access"
                && matches!(reply.data("status")?, b"approved" | b"revoked"),
            "advanced enrollment was refused"
        );
        let enrollment = dict([
            ("root_cert", reply.field("root_cert")?.clone()),
            ("access_cert", reply.field("access_cert")?.clone()),
            ("acl", reply.field("acl")?.clone()),
        ]);
        let mut shares = self.advanced.lock().unwrap();
        let registration = shares.shares.get(id).ok_or(NotFound)?;
        let key = Arc::new(Advanced::load(
            identity,
            &enrollment,
            Some(pinned),
            shares.acl_storage(id),
            None,
        )?);
        let folder = Arc::new(shares.open_folder(
            id,
            registration.path.clone(),
            key,
            self.peer,
            self.extended_attributes,
            advanced_preferences(),
        )?);
        let mut next = registration.data.clone();
        next.put("enrollment", enrollment);
        next.put("secret", bytes(b""));
        next.put("host", bytes(host.format()));
        shares.persist(id, &next)?;
        let registration = shares.shares.get_mut(id).expect("registered share");
        registration.data = next;
        registration.folder = Some(folder);
        registration.address = Some(host);
        registration.candidates.clear();
        self.wake_sync();
        Ok(true)
    }
}
