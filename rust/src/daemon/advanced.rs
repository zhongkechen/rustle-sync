// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::management_http::Method;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value as Json};

use crate::advanced::{
    entry_digest, entry_id, legacy_enrollment_denial, validate_identity, verify_invite_proof,
    AclStorage, Advanced, Identity, Invitation, TlsRole,
};
use crate::bencode::{bytes, dict, frame, int, Dict, Value};
use crate::crypto::{random, sha1, ShareKey};
use crate::folder::{now, Folder, Preferences};
use crate::wire::{AccessRevoked, Credential, PeerId, Stream, Tunnel};

use super::{
    sqlite_store::{read_disk_preferences, SqliteStore},
    KnownHost, Node, NotFound, Registered, Registration,
};

const DEFAULT_INVITE_TTL: u64 = 24 * 60 * 60;
const MAX_INVITE_TTL: u64 = 7 * DEFAULT_INVITE_TTL;
const MAX_ACTIVE_INVITES: usize = 256;
const MAX_PENDING_REQUESTS: usize = 256;
const MAX_ADVANCED_MEMBERS: usize = 4096;
const MAX_INVITE_USES: u64 = 4096;

struct LiveInvite<'a> {
    route: &'a Vec<u8>,
    secret: &'a [u8],
    management_id: &'a [u8],
    expires: i64,
    remaining: Option<i64>,
}

fn invite_remaining(data: &Value, route: &[u8]) -> Option<i64> {
    data.get("invite_uses")
        .and_then(|value| value.map().ok())
        .and_then(|uses| uses.get(route))
        .and_then(|value| value.int().ok())
}

// Keep applicant-supplied fields separate from the owner's membership decisions.
fn pending_invitation_member(request: &Value) -> Result<([u8; 32], Value)> {
    let identity = request.field("identity")?;
    ensure!(
        identity.map()?.len() == 2,
        "invalid advanced invitation identity fields"
    );
    let name = identity.data("name")?;
    let keys = identity.field("public_keys")?;
    let user = validate_identity(name, keys)?;
    Ok((
        user,
        dict([
            ("name", bytes(name)),
            ("public_keys", keys.clone()),
            (
                "tunnel_revocation",
                int(usize::from(request.number_or("tunnel_revocation", 0)? == 1)),
            ),
        ]),
    ))
}

struct Share {
    data: Value,
    tls_revocations: Arc<BTreeSet<Vec<u8>>>,
    registration: Registration,
    key: Option<Arc<Advanced>>,
    host_cursor: usize,
    identity: Arc<Identity>,
    folder: Option<Arc<Folder>>,
    candidates: VecDeque<(SocketAddr, Instant)>,
}

impl Share {
    // Derived from the signed ACL and stored enrollment requests at startup
    // and on revocation. Tunnel-capable members receive the authenticated
    // tunnel error instead. No extra persistent state or per-handshake scan.
    fn tls_revocations(data: &Value, key: &Advanced) -> Result<Arc<BTreeSet<Vec<u8>>>> {
        let mut revoked = BTreeSet::new();
        if key.identity.user == key.owner {
            for (id, member) in data.field("members")?.map()? {
                if let Some(cert) = member.get("access_cert") {
                    if member.number_or("tunnel_revocation", 0)? != 1
                        && !key.active(&id.as_slice().try_into()?)
                    {
                        revoked.insert(cert.bytes()?.to_vec());
                    }
                }
            }
        }
        Ok(Arc::new(revoked))
    }

    fn denied(&self) -> bool {
        self.data.number_or("denied", 0).ok() == Some(1)
    }

    fn pending_requests(&self) -> Result<Vec<Json>> {
        Ok(self
            .data
            .field("members")?
            .map()?
            .iter()
            .filter(|(_, value)| {
                value.get("access_cert").is_none() && value.number_or("denied", 0).ok() != Some(1)
            })
            .map(|(user, record)| {
                json!({
                    "id": hex::encode(user),
                    "name": String::from_utf8_lossy(record.data("name").unwrap_or_default()),
                })
            })
            .collect())
    }

    fn role(&self) -> &'static str {
        if self.denied() {
            return "denied";
        }
        if self.data.number_or("revoked", 0).ok() == Some(1) {
            return "revoked";
        }
        self.key.as_ref().map_or("pending", |key| key.role())
    }

    fn discovery_enabled(&self, tracker: bool) -> bool {
        let prefs = &self.registration.prefs;
        !self.registration.disconnected
            && !prefs.paused
            && if tracker {
                prefs.usetracker
            } else {
                prefs.searchlan
            }
    }

    fn live_invite(&self, route: &[u8], timestamp: i64) -> Option<LiveInvite<'_>> {
        let invites = self.data.get("invites")?.map().ok()?;
        let (route, secret) = invites.get_key_value(route)?;
        let expires = self
            .data
            .get("invite_expiry")?
            .map()
            .ok()?
            .get(route)?
            .int()
            .ok()?;
        let management_id = self
            .data
            .get("invite_ids")?
            .map()
            .ok()?
            .get(route)?
            .bytes()
            .ok()?;
        (expires > timestamp && management_id.len() == 20).then_some(LiveInvite {
            route,
            secret: secret.bytes().ok()?,
            management_id,
            expires,
            remaining: invite_remaining(&self.data, route),
        })
    }

    fn live_invites(&self, timestamp: i64) -> impl Iterator<Item = LiveInvite<'_>> {
        self.data
            .get("invites")
            .and_then(|entry| entry.map().ok())
            .into_iter()
            .flatten()
            .filter_map(move |(route, _)| self.live_invite(route, timestamp))
    }

    fn advertised_invites(&self, timestamp: i64) -> impl Iterator<Item = LiveInvite<'_>> {
        self.live_invites(timestamp)
            .filter(|invite| invite.remaining != Some(0))
    }

    fn pending_id(&self) -> Option<[u8; 20]> {
        let secret = self
            .data
            .data("secret")
            .ok()
            .filter(|secret| !secret.is_empty())?;
        (!self.registration.disconnected && self.folder.is_none()).then(|| sha1(&[secret]))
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
    volume: PathBuf,
    shares: BTreeMap<String, Share>,
    pending: BTreeSet<String>,
}

impl Shares {
    pub(super) fn load(
        storage: &Path,
        peer: PeerId,
        extended: bool,
        posix_fs_acl_mode: u8,
    ) -> Result<Self> {
        let mut result = Self {
            volume: storage.to_path_buf(),
            shares: BTreeMap::new(),
            pending: BTreeSet::new(),
        };
        for (id, cfg, row) in SqliteStore::open(storage)?.advanced_rows()? {
            let path = match cfg.get("path") {
                Some(Json::Null) => None,
                Some(Json::String(value)) => {
                    let path = PathBuf::from(value);
                    ensure!(
                        path.is_absolute() && !result.overlaps(&path),
                        "invalid advanced folder path"
                    );
                    Some(path)
                }
                _ => bail!("invalid advanced folder path"),
            };
            let name = cfg["name"]
                .as_str()
                .context("missing advanced share name")?
                .to_owned();
            let hosts = cfg
                .get("hosts")
                .cloned()
                .map(serde_json::from_value::<Vec<String>>)
                .transpose()?
                .unwrap_or_default();
            let registration = Registration {
                path: path.clone().unwrap_or_default(),
                disconnected: path.is_none(),
                native_pending: false,
                native_link: None,
                local_id: Some(id.clone()),
                name,
                hosts: hosts
                    .iter()
                    .map(|host| KnownHost::parse(host))
                    .collect::<Result<_>>()?,
                prefs: read_disk_preferences(&cfg)?,
                secret: String::new(),
                master: false,
                job: None,
            };
            let identity = Arc::new(Identity::load_pkcs8(row.field("identity")?)?);
            let owner = row.num("owner")?;
            ensure!(matches!(owner, 0 | 1), "invalid advanced owner flag");
            let mut data = dict([
                ("identity", identity.private()?),
                ("owner", int(owner as usize)),
            ]);
            for (disk, memory) in [
                ("invite", "secret"),
                ("share", "share"),
                ("denied", "denied"),
                ("revoked", "revoked"),
                ("members", "members"),
                ("invites", "invites"),
                ("invite_expiry", "invite_expiry"),
                ("invite_ids", "invite_ids"),
                ("invite_uses", "invite_uses"),
            ] {
                if let Some(field) = row.get(disk) {
                    data.put(memory, field.clone());
                }
            }
            let mut folder = None;
            let mut key = None;
            let mut tls_revocations = Arc::default();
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
                if !registration.disconnected {
                    folder = Some(Arc::new(super::open_registration(
                        storage,
                        &registration,
                        ShareKey::advanced(advanced.clone()),
                        peer,
                        extended,
                        registration.prefs.clone(),
                        posix_fs_acl_mode,
                    )?));
                }
                tls_revocations = Share::tls_revocations(&data, &advanced)?;
                key = Some(advanced);
                data.put("enrollment", enrollment);
            } else {
                ensure!(owner == 0, "stored advanced owner has no enrollment");
            }
            result.shares.insert(
                id,
                Share {
                    data,
                    tls_revocations,
                    registration,
                    key,
                    host_cursor: 0,
                    identity,
                    folder,
                    candidates: VecDeque::new(),
                },
            );
        }
        Ok(result)
    }

    fn acl_storage(&self, id: &str) -> AclStorage {
        AclStorage {
            volume: self.volume.clone(),
            folder: id.to_owned(),
        }
    }

    pub(super) fn contains(&self, path: &Path) -> bool {
        self.shares.values().any(|share| {
            !share.registration.disconnected && path.starts_with(&share.registration.path)
        })
    }

    pub(super) fn overlaps(&self, path: &Path) -> bool {
        self.shares
            .values()
            .filter(|share| !share.registration.disconnected)
            .map(|share| &share.registration.path)
            .any(|root| root.starts_with(path) || path.starts_with(root))
    }

    pub(super) fn append_views(
        &self,
        node: &Node,
        active: &mut Vec<Json>,
        disconnected: &mut Vec<Json>,
    ) {
        for share in self.shares.values() {
            let Some(key) = &share.key else { continue };
            let view = super::folder_view(
                node,
                &ShareKey::advanced(key.clone()),
                &share.registration,
                share.folder.as_ref(),
                false,
            );
            if share.registration.disconnected {
                disconnected.push(view);
            } else {
                active.push(view);
            }
        }
    }

    // Called with the normal registry locked before the advanced registry.
    // An enrolled share keeps its verified key and ACL even when unmounted.
    pub(super) fn folder_request(
        &mut self,
        node: &Node,
        registered: &Registered,
        method: &Method,
        id: &str,
        tail: &[&str],
        body: Json,
    ) -> Result<Json> {
        let share = self.shares.get(id).ok_or(NotFound)?;
        let key = share.key.clone().ok_or(NotFound)?;
        let share_key = ShareKey::advanced(key.clone());
        let previous = &share.registration;
        let mut next = previous.clone();
        match (method, tail) {
            (Method::Get, [] | ["activity"]) => {
                return Ok(super::folder_view(
                    node,
                    &share_key,
                    previous,
                    share.folder.as_ref(),
                    false,
                ))
            }
            (Method::Get, ["prefs"]) => return Ok(serde_json::to_value(&previous.prefs)?),
            (Method::Get, ["peers", peer @ ..]) => {
                return super::folder_peer_response(node, &share_key, previous, peer);
            }
            (_, ["knownhosts", ..]) => {
                let result = super::known_hosts_request(method, tail, body, &mut next.hosts)?;
                if method != &Method::Get {
                    SqliteStore::open(&self.volume)?.save_advanced_registration(&next)?;
                    let share = self.shares.get_mut(id).expect("registered share");
                    share.registration = next;
                    share.host_cursor = 0;
                    node.wake_sync();
                }
                return Ok(result);
            }
            (Method::Patch | Method::Put, [] | ["prefs"]) => {
                super::patch_registration(node, &mut next, &share_key, &body, |root| {
                    registered.folders.values().any(|folder| {
                        root.starts_with(&folder.root) || folder.root.starts_with(root)
                    }) || self.shares.iter().any(|(other, share)| {
                        let reg = &share.registration;
                        other != id
                            && !reg.disconnected
                            && (root.starts_with(&reg.path) || reg.path.starts_with(root))
                    })
                })?;
            }
            _ => return Err(NotFound.into()),
        }
        let replacement =
            super::transition_mount(node, share.folder.as_ref(), &next, share_key, || {
                SqliteStore::open(&self.volume)?.save_advanced_registration(&next)
            })?;
        let share = self.shares.get_mut(id).expect("registered share");
        share.registration = next;
        let displaced = std::mem::replace(&mut share.folder, replacement).filter(|old| {
            share
                .folder
                .as_ref()
                .is_none_or(|new| !Arc::ptr_eq(old, new))
        });
        node.wake_sync();
        if let Some(folder) = displaced {
            folder.refresh_markers(true)?;
        }
        if let Some(folder) = &share.folder {
            folder.refresh_markers(false)?;
        }
        if tail.is_empty() {
            Ok(super::folder_view(
                node,
                &ShareKey::advanced(key),
                &share.registration,
                share.folder.as_ref(),
                false,
            ))
        } else {
            Ok(serde_json::to_value(&share.registration.prefs)?)
        }
    }

    pub(super) fn mounted_folder(&self, id: &str) -> Option<Arc<Folder>> {
        self.shares.get(id)?.folder.clone()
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
            routes.extend(
                share
                    .advertised_invites(now())
                    .map(|invite| (invite.route.clone(), true)),
            );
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
        self.persist_record(id, state, None, None)
    }

    fn persist_record(
        &self,
        id: &str,
        state: &Value,
        initial: Option<&Registration>,
        owner: Option<&KnownHost>,
    ) -> Result<()> {
        let identity = Identity::load(state.field("identity")?)?;
        let mut data = dict([
            ("identity", identity.private_pkcs8()?),
            ("owner", state.field("owner")?.clone()),
        ]);
        for (memory, disk) in [
            ("secret", "invite"),
            ("share", "share"),
            ("denied", "denied"),
            ("revoked", "revoked"),
            ("invites", "invites"),
            ("invite_expiry", "invite_expiry"),
            ("invite_ids", "invite_ids"),
            ("invite_uses", "invite_uses"),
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
        SqliteStore::open(&self.volume)?.put_advanced_record(
            id,
            initial,
            data,
            owner.map(KnownHost::format).as_deref(),
        )
    }

    fn invite(&self, invite_id: &[u8]) -> Option<(&str, &[u8])> {
        self.shares.iter().find_map(|(id, share)| {
            if share.registration.disconnected || share.registration.prefs.paused {
                return None;
            }
            let invite = share.live_invite(invite_id, now())?;
            Some((id.as_str(), invite.secret))
        })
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

    pub(super) fn legacy_pending_requests(&self) -> Result<Json> {
        let shares = self.advanced.lock().unwrap();
        let mut rows = Vec::new();
        for (id, share) in &shares.shares {
            if share.data.num("owner")? != 1 {
                continue;
            }
            // The enrollment identity has no requested permission level.
            // Approval must specify one explicitly.
            for request in share.pending_requests()? {
                rows.push(json!({
                    "id": id,
                    "user_identity": {
                        "fingerprint": request["id"],
                        "username": request["name"],
                    },
                }));
            }
        }
        Ok(json!(rows))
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
                        "name": share.registration.name,
                        "path": (!share.registration.disconnected).then_some(&share.registration.path),
                    })
                })
                .collect();
            return Ok(json!({"shares": items}));
        }
        let id = *route.first().ok_or(NotFound)?;
        let share = shares.shares.get(id).ok_or(NotFound)?;
        if method == &Method::Get && route.len() == 1 {
            return Ok(json!({"id": id, "role": share.role()}));
        }
        let key = share
            .key
            .as_ref()
            .context("advanced membership is pending")?;
        ensure!(
            key.owner == key.identity.user,
            "advanced operation requires the owner"
        );
        match (method, &route[1..]) {
            (Method::Post, ["invites"]) => {
                let ttl = match body.get("ttl") {
                    Some(value) => value
                        .as_u64()
                        .context("invalid advanced invitation lifetime")?,
                    None => DEFAULT_INVITE_TTL,
                };
                ensure!(
                    (1..=MAX_INVITE_TTL).contains(&ttl),
                    "invalid advanced invitation lifetime"
                );
                let max_uses = match body.get("max_uses") {
                    Some(value) => Some(
                        value
                            .as_u64()
                            .context("invalid advanced invitation use limit")?,
                    ),
                    None => None,
                };
                if let Some(max_uses) = max_uses {
                    ensure!(
                        (1..=MAX_INVITE_USES).contains(&max_uses),
                        "invalid advanced invitation use limit"
                    );
                }
                let timestamp = now();
                let mut invites = Dict::new();
                let mut expiries = Dict::new();
                let mut management_ids = Dict::new();
                let mut uses = Dict::new();
                for invite in share.live_invites(timestamp) {
                    invites.insert(invite.route.clone(), bytes(invite.secret));
                    expiries.insert(invite.route.clone(), Value::Int(invite.expires));
                    management_ids.insert(invite.route.clone(), bytes(invite.management_id));
                    if let Some(remaining) = invite.remaining {
                        uses.insert(invite.route.clone(), Value::Int(remaining));
                    }
                }
                ensure!(
                    invites.len() < MAX_ACTIVE_INVITES,
                    "advanced invitation limit reached"
                );
                let invite = Invitation {
                    share: key.share,
                    secret: random(),
                };
                let route = invite.id();
                // The management API does not expose the invitation wire route.
                let management_id = loop {
                    let candidate = random::<20>();
                    if candidate != route
                        && candidate != invite.secret
                        && !management_ids
                            .values()
                            .any(|id| id.bytes().ok() == Some(&candidate))
                    {
                        break candidate;
                    }
                };
                let link = invite.link(&share.registration.name);
                let expires = timestamp + ttl as i64;
                invites.insert(route.to_vec(), bytes(invite.secret));
                expiries.insert(route.to_vec(), Value::Int(expires));
                management_ids.insert(route.to_vec(), bytes(management_id));
                if let Some(max_uses) = max_uses {
                    uses.insert(route.to_vec(), Value::Int(max_uses as i64));
                }
                let mut next = share.data.clone();
                next.put("invites", Value::Dict(invites));
                next.put("invite_expiry", Value::Dict(expiries));
                next.put("invite_ids", Value::Dict(management_ids));
                next.put("invite_uses", Value::Dict(uses));
                shares.persist(id, &next)?;
                shares.shares.get_mut(id).expect("registered share").data = next;
                self.wake_sync();
                let mut response = json!({"invite": link, "id": hex::encode(management_id), "expires_at": expires});
                if let Some(max_uses) = max_uses {
                    response["max_uses"] = json!(max_uses);
                    response["remaining_uses"] = json!(max_uses);
                }
                Ok(response)
            }
            (Method::Get, ["invites"]) => {
                let mut active: Vec<_> = share.live_invites(now()).collect();
                active.sort_unstable_by_key(|invite| invite.management_id);
                let invites: Vec<_> = active.into_iter()
                    .map(|invite| {
                        let mut record = json!({"id": hex::encode(invite.management_id), "expires_at": invite.expires});
                        if let Some(remaining) = invite.remaining {
                            record["remaining_uses"] = json!(remaining);
                        }
                        record
                    })
                    .collect();
                Ok(json!({"invites": invites}))
            }
            (Method::Delete, ["invites", invite_id]) => {
                let management_id = <[u8; 20]>::try_from(hex::decode(invite_id)?)
                    .ok()
                    .context("invalid advanced invitation ID")?;
                let mut management_ids = share
                    .data
                    .get("invite_ids")
                    .map(Value::map)
                    .transpose()?
                    .cloned()
                    .unwrap_or_default();
                let route = management_ids
                    .iter()
                    .find_map(|(route, id)| {
                        (id.bytes().ok() == Some(&management_id)).then(|| route.clone())
                    })
                    .ok_or(NotFound)?;
                let mut invites = share.data.field("invites")?.map()?.clone();
                let mut expiries = share
                    .data
                    .get("invite_expiry")
                    .map(Value::map)
                    .transpose()?
                    .cloned()
                    .unwrap_or_default();
                if invites.remove(route.as_slice()).is_none() {
                    return Err(NotFound.into());
                }
                expiries.remove(route.as_slice());
                management_ids.remove(route.as_slice());
                let mut uses = share
                    .data
                    .get("invite_uses")
                    .map(Value::map)
                    .transpose()?
                    .cloned()
                    .unwrap_or_default();
                uses.remove(route.as_slice());
                let mut next = share.data.clone();
                next.put("invites", Value::Dict(invites));
                next.put("invite_expiry", Value::Dict(expiries));
                next.put("invite_ids", Value::Dict(management_ids));
                next.put("invite_uses", Value::Dict(uses));
                shares.persist(id, &next)?;
                shares.shares.get_mut(id).expect("registered share").data = next;
                self.wake_sync();
                Ok(json!({"id": hex::encode(management_id)}))
            }
            (Method::Get, ["requests"]) => Ok(json!({"requests": share.pending_requests()?})),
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
                let folder = share
                    .folder
                    .as_ref()
                    .context("advanced share disconnected")?;
                let access =
                    folder.update_advanced_member(user, role, approve.then_some(&*record))?;
                if let Some(access) = access {
                    record.put("access_cert", bytes(access));
                    let mut next = share.data.clone();
                    next.put("members", Value::Dict(members));
                    shares.shares.get_mut(id).expect("registered share").data = next;
                } else if action == "revoke" {
                    let revoked = Share::tls_revocations(&share.data, key)?;
                    shares
                        .shares
                        .get_mut(id)
                        .expect("registered share")
                        .tls_revocations = revoked;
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
        let registration = Registration {
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            path: path.clone(),
            disconnected: false,
            native_pending: false,
            native_link: None,
            local_id: Some(id.clone()),
            hosts: address.into_iter().collect(),
            secret: String::new(),
            prefs: Preferences {
                searchlan,
                usetracker,
                ..Preferences::default()
            },
            master: false,
            job: None,
        };
        let mut data = dict([
            ("identity", identity.private()?),
            ("owner", int(invitation.is_none() as usize)),
        ]);
        let folder = if let Some(invite) = invitation {
            data.put("share", bytes(invite.share));
            data.put("secret", bytes(invite.secret));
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
            Some(Arc::new(super::open_registration(
                &self.storage,
                &registration,
                ShareKey::advanced(key),
                self.peer,
                self.extended_attributes,
                registration.prefs.clone(),
                self.posix_fs_acl_mode,
            )?))
        };
        shares.persist_record(&id, &data, Some(&registration), None)?;
        shares.shares.insert(
            id.clone(),
            Share {
                data,
                tls_revocations: Arc::default(),
                registration,
                key: folder.as_ref().and_then(|f| f.key.advanced.clone()),
                host_cursor: 0,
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
        let deadline = Instant::now() + Duration::from_secs(40);
        let mut previous = None;
        for _ in 0..16 {
            let mut opening = tunnel.receive_before(deadline)?;
            if previous == Some(opening.channel) && opening.op == 4 && opening.payload.is_empty() {
                opening = tunnel.receive_before(deadline)?;
                previous = None;
            }
            ensure!(
                opening.op == 1 && opening.payload.is_empty() && previous != Some(opening.channel),
                "invalid invitation session opening"
            );
            let channel = opening.channel;
            tunnel.mux(2, channel, &[])?;
            let request = tunnel.read_record_before(channel, deadline)?;
            ensure!(
                request.data("m")? == b"get_access",
                "invalid invitation request"
            );
            let (user, mut member) = pending_invitation_member(&request)?;
            member.put("request_invite", bytes(&tunnel.share));
            let binding = tunnel.invite_binding()?;
            let answer = {
                let mut shares = self.advanced.lock().unwrap();
                let (id, _) = shares.invite(&tunnel.share).context("invitation expired")?;
                let id = id.to_owned();
                let share = &shares.shares[&id];
                let owner = share.key.as_ref().context("advanced owner unavailable")?;
                let keys = request.field("identity")?.field("public_keys")?;
                match request.get("proof") {
                    Some(proof) => verify_invite_proof(
                        keys,
                        proof,
                        &owner.share,
                        &tunnel.share,
                        &user,
                        &binding,
                    )?,
                    None => ensure!(
                        request.number_or("tunnel_revocation", 0)? != 1,
                        "advanced invitation requires proof of possession"
                    ),
                }
                ensure!(
                    user != owner.owner,
                    "cannot enroll the advanced share owner"
                );
                let members = share.data.field("members")?.map()?;
                if members
                    .get(user.as_slice())
                    .is_some_and(|record| record.number_or("denied", 0).ok() == Some(1))
                {
                    let root = share.data.field("enrollment")?.data("root_cert")?;
                    let record = &members[user.as_slice()];
                    ensure!(
                        record.data("request_invite").ok() == Some(tunnel.share.as_slice()),
                        "advanced denial belongs to another invitation"
                    );
                    let mut answer = share.identity.denial(root, &tunnel.share, &user)?;
                    if request.number_or("tunnel_revocation", 0)? != 1 {
                        answer.put("m", bytes(b"access"));
                        answer.put("status", bytes(b"rejected"));
                    }
                    answer
                } else if let Some(access) = members
                    .get(user.as_slice())
                    .and_then(|record| record.get("access_cert"))
                {
                    let enrollment = share.data.field("enrollment")?;
                    if owner.active(&user) {
                        dict([
                            ("m", bytes(b"access")),
                            ("status", bytes(b"approved")),
                            ("acl", Value::List(owner.records())),
                            ("root_cert", enrollment.field("root_cert")?.clone()),
                            ("access_cert", access.clone()),
                        ])
                    } else {
                        dict([
                            ("m", bytes(b"access")),
                            ("status", bytes(b"revoked")),
                            ("root_cert", enrollment.field("root_cert")?.clone()),
                            ("access_cert", access.clone()),
                        ])
                    }
                } else {
                    if !members.contains_key(user.as_slice()) {
                        ensure!(
                            share
                                .live_invite(&tunnel.share, now())
                                .is_some_and(|invite| invite.remaining != Some(0)),
                            "invitation expired"
                        );
                        ensure!(
                            members.len() < MAX_ADVANCED_MEMBERS,
                            "advanced member limit reached"
                        );
                        ensure!(
                            members
                                .values()
                                .filter(|record| record.get("access_cert").is_none()
                                    && record.number_or("denied", 0).ok() != Some(1))
                                .count()
                                < MAX_PENDING_REQUESTS,
                            "advanced pending request limit reached"
                        );
                        let mut members = members.clone();
                        members.insert(user.to_vec(), member);
                        let mut next = share.data.clone();
                        next.put("members", Value::Dict(members));
                        if let Some(remaining) = invite_remaining(&share.data, &tunnel.share) {
                            let mut uses = share
                                .data
                                .get("invite_uses")
                                .map(Value::map)
                                .transpose()?
                                .cloned()
                                .unwrap_or_default();
                            uses.insert(
                                tunnel.share.clone(),
                                Value::Int(remaining.saturating_sub(1)),
                            );
                            next.put("invite_uses", Value::Dict(uses));
                        }
                        shares.persist(&id, &next)?;
                        shares.shares.get_mut(&id).expect("registered share").data = next;
                    }
                    dict([("m", bytes(b"pending"))])
                }
            };
            let pending = answer.data("m")? == b"pending";
            tunnel.message(channel, &answer)?;
            if !pending {
                return Ok(());
            }
            previous = Some(channel);
        }
        Ok(())
    }

    pub(super) fn accept_advanced(&self, socket: TcpStream, share: [u8; 32]) -> Result<()> {
        ensure!(!self.paused.load(Ordering::Acquire), "client is paused");
        let (folder, revoked) = self
            .advanced
            .lock()
            .unwrap()
            .shares
            .values()
            .find_map(|entry| {
                let folder = entry.folder.as_ref()?;
                (folder.key.share == share)
                    .then(|| (Arc::clone(folder), Arc::clone(&entry.tls_revocations)))
            })
            .context("advanced share unavailable")?;
        let key = folder
            .key
            .advanced
            .as_ref()
            .context("advanced credentials unavailable")?;
        let (tls, user) = key.tls(socket, TlsRole::Server(revoked))?;
        let mut tunnel =
            Tunnel::secure(tls, self.peer, &share, user, true, key.role() == "revoked")?;
        self.configure_tunnel(&mut tunnel);
        self.sync_session(tunnel, folder, true).map(|_| ())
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
        let (tls, user) = key.tls(socket, TlsRole::Client)?;
        let tunnel = Tunnel::secure(tls, self.peer, &key.share, user, false, false);
        // Only a verified owner can establish revocation. A failed TLS
        // handshake, timeout or connection reset is not authoritative.
        if user == key.owner && tunnel.as_ref().err().is_some_and(AccessRevoked::reported) {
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
                let reg = &share.registration;
                if folder.running() && reg.prefs.usehosts && !reg.hosts.is_empty() {
                    // Rotate the starting address even with a one-connection limit.
                    for host in reg
                        .hosts
                        .iter()
                        .cycle()
                        .skip(share.host_cursor)
                        .take(reg.hosts.len())
                    {
                        self.start_contact(id, host.clone(), folder, None);
                    }
                    share.host_cursor = (share.host_cursor + 1) % reg.hosts.len();
                }
            } else if !share.denied()
                && !share.registration.disconnected
                && !share.registration.prefs.paused
                && pending.len() < super::MAX_CONNECTIONS
                && !pending.contains(id)
            {
                let mut candidates = share.registration.hosts.clone();
                for host in share.discovered_hosts() {
                    if !candidates.iter().any(|known| known.id() == host.id()) {
                        candidates.push(host);
                    }
                }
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
                (
                    "proof",
                    identity.sign_invite_proof(
                        data.data("share")?,
                        &sha1(&[secret]),
                        &tunnel.invite_binding()?,
                    )?,
                ),
            ]),
        )?;
        let mut reply = tunnel.read_record(channel)?;
        if reply.data("m")? == b"pending" && tunnel.ready(Duration::from_secs(2))? {
            reply = tunnel.read_record(channel)?;
        }
        if reply.data("m")? == b"pending" {
            return Ok(false);
        }
        if legacy_enrollment_denial(&reply, data.data("share")?, secret, &identity.user)? {
            let mut shares = self.advanced.lock().unwrap();
            let registration = shares.shares.get(id).ok_or(NotFound)?;
            if self.stopping.load(Ordering::Acquire)
                || registration.key.is_some()
                || registration.data.data("secret")? != secret
                || registration.data.data("share")? != data.data("share")?
                || !Arc::ptr_eq(&registration.identity, &identity)
            {
                return Ok(false);
            }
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
        if reply.data("status")? == b"revoked" && reply.get("acl").is_none() {
            let mut shares = self.advanced.lock().unwrap();
            let registration = shares.shares.get(id).ok_or(NotFound)?;
            if self.stopping.load(Ordering::Acquire)
                || registration.key.is_some()
                || registration.data.data("secret")? != secret
                || registration.data.data("share")? != data.data("share")?
                || !Arc::ptr_eq(&registration.identity, &identity)
            {
                return Ok(false);
            }
            let mut next = registration.data.clone();
            next.put("revoked", int(1));
            next.put("secret", bytes(b""));
            shares.persist(id, &next)?;
            let registration = shares.shares.get_mut(id).expect("registered share");
            registration.data = next;
            registration.candidates.clear();
            self.wake_sync();
            return Ok(true);
        }
        let enrollment = dict([
            ("root_cert", reply.field("root_cert")?.clone()),
            ("access_cert", reply.field("access_cert")?.clone()),
            ("acl", reply.field("acl")?.clone()),
        ]);
        let mut shares = self.advanced.lock().unwrap();
        let share = shares.shares.get(id).ok_or(NotFound)?;
        let key = Arc::new(Advanced::load(
            identity,
            &enrollment,
            Some(pinned),
            shares.acl_storage(id),
            None,
        )?);
        let reg = &share.registration;
        ensure!(!reg.disconnected, "advanced share disconnected");
        let folder = Arc::new(super::open_registration(
            &self.storage,
            reg,
            ShareKey::advanced(key.clone()),
            self.peer,
            self.extended_attributes,
            reg.prefs.clone(),
            self.posix_fs_acl_mode,
        )?);
        let mut next = share.data.clone();
        next.put("enrollment", enrollment);
        next.put("secret", bytes(b""));
        shares.persist_record(id, &next, None, Some(&host))?;
        let share = shares.shares.get_mut(id).expect("registered share");
        share.data = next;
        share.folder = Some(folder);
        share.key = Some(key);
        let hosts = &mut share.registration.hosts;
        hosts.retain(|known| known.id() != host.id());
        hosts.insert(0, host);
        share.candidates.clear();
        self.wake_sync();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_invitation_member_has_only_validated_fields() {
        let identity = Identity::create(b"Test applicant").unwrap();
        let public = identity.public();
        let (user, member) =
            pending_invitation_member(&dict([("identity", public.clone())])).unwrap();
        assert_eq!(user, identity.user);
        assert_eq!(
            member,
            dict([
                ("name", bytes(b"Test applicant")),
                ("public_keys", public.field("public_keys").unwrap().clone()),
                ("tunnel_revocation", int(0)),
            ])
        );
        let (_, capable_member) =
            pending_invitation_member(&dict([("identity", public), ("tunnel_revocation", int(1))]))
                .unwrap();
        assert_eq!(capable_member.num("tunnel_revocation").unwrap(), 1);
    }

    #[test]
    fn pending_invitation_member_rejects_unknown_identity_fields() {
        let identity = Identity::create(b"Test applicant").unwrap();
        let mut public = identity.public();
        public.put("display_label", bytes(b"Optional profile label"));
        assert!(pending_invitation_member(&dict([("identity", public)])).is_err());
    }
}
