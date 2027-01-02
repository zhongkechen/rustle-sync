// SPDX-License-Identifier: MPL-2.0

//! Foreground daemon and its REST management interface.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, DirBuilder};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc, Arc, Condvar, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use crate::management_http::{ConnectionLimits, Header, Method, Request, Response, Server};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{random, read_path, sha1, RelativePath, ShareKey};
use crate::folder::{visible_name, ArchiveDestinationExcluded, Folder, Preferences};
use crate::lan::Lan;
use crate::peer::Session;
use crate::rate::Rates;
use crate::wire::{PeerId, Stream, Tunnel};
use crate::{dht::Dht, links, relay, tracker, utp};

mod advanced;
mod diagnostics;
mod discovery;
mod jobs;
mod master;
mod migrate;
mod nat;
// Experimental format codec; do not change live M-key registration yet.
#[allow(dead_code)]
mod native_master_records;
mod settings;
pub(crate) mod sqlite_store;
pub use crate::arguments::StorageProtection;
use crate::startup_config::{self, read_config};
pub use crate::startup_config::{print_config, SAMPLE_CONFIG};
mod watch;
mod web;
#[cfg(windows)]
mod windows_shutdown;

use discovery::{Discovered, Discovery};
use jobs::Job;
use settings::Settings;
use web::Management;

pub use migrate::{migrate_state, Migration};

const MAX_CONNECTIONS: usize = 32;
const MAX_FOLDERS: usize = 256;
const MAX_HOSTS: usize = 64;
const DEFAULT_RESCAN_INTERVAL_SECONDS: f64 = 600.0;
const MAX_SYNC_INTERVAL: Duration = Duration::from_secs(3);
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

fn rescan_interval(option: Option<f64>, configured: Option<f64>) -> Result<Duration> {
    let seconds = option
        .or(configured)
        .unwrap_or(DEFAULT_RESCAN_INTERVAL_SECONDS);
    ensure!(
        (0.1..=86400.0).contains(&seconds),
        "invalid folder_rescan_interval"
    );
    Ok(Duration::from_secs_f64(seconds))
}

fn sync_interval(rescan: Duration) -> Duration {
    rescan.min(MAX_SYNC_INTERVAL)
}

fn dht_refresh_interval(configured: Option<f64>) -> Result<Duration> {
    let seconds = configured.unwrap_or(180.0);
    ensure!(
        (0.1..=86400.0).contains(&seconds),
        "invalid DHT refresh interval"
    );
    Ok(Duration::from_secs_f64(seconds))
}

#[cfg(unix)]
extern "C" fn stop_signal(_signal: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::Release);
}

/// Optional CLI overrides for the daemon configuration.
#[derive(Default)]
pub struct Options {
    pub config: Option<PathBuf>,
    pub storage: Option<PathBuf>,
    pub listen: Option<String>,
    pub http: Option<String>,
    pub link_url: Option<String>,
    pub interval: Option<f64>,
    pub max_parallel_peers: Option<usize>,
    pub verbose: bool,
}

#[derive(Default, Deserialize)]
struct Config {
    storage_path: Option<PathBuf>,
    directory_root: Option<PathBuf>,
    folder_rescan_interval: Option<f64>,
    listening_address: Option<String>,
    listening_port: Option<u16>,
    lan_discovery: Option<bool>,
    lan_discovery_mode: Option<u8>,
    lan_port: Option<u16>,
    lan_group: Option<Ipv4Addr>,
    lan_group6: Option<Ipv6Addr>,
    bind_interface: Option<String>,
    enable_ipv6: Option<bool>,
    network_check_interval: Option<f64>,
    sync_extended_attributes: Option<bool>,
    #[serde(default)]
    posix_fs_acl_mode: u8,
    ignore_symlinks: Option<bool>,
    enable_file_system_notifications: Option<bool>,
    shared_folders: Option<Vec<StartupFolder>>,
    master_secret: Option<String>,
    identity: Option<String>,
    master_hosts: Option<Value>,
    master_search_lan: Option<bool>,
    master_use_dht: Option<bool>,
    master_use_tracker: Option<bool>,
    master_use_relay: Option<bool>,
    download_limit: Option<u64>,
    upload_limit: Option<u64>,
    device_name: Option<String>,
    folders_storage_path: Option<PathBuf>,
    files_default_path: Option<PathBuf>,
    share_file_ttl: Option<u64>,
    transfer_job_verify_downloaded_files: Option<bool>,
    sync_trash_ttl: Option<u64>,
    #[serde(alias = "link_domain")]
    link_url: Option<String>,
    #[serde(alias = "config_url")]
    sync_conf_url: Option<String>,
    config_refresh_interval: Option<f64>,
    tracker_refresh_interval: Option<f64>,
    tracker_mode: Option<String>,
    max_parallel_peers: Option<usize>,
    relay_fallback_delay: Option<f64>,
    direct_upgrade_interval: Option<f64>,
    sync_max_time_diff: Option<u64>,
    #[serde(default)]
    folder_defaults: FolderDefaults,
    #[serde(default)]
    folder_config: tracker::SyncConf,
    trackers: Option<Vec<tracker::Endpoint>>,
    relays: Option<Vec<tracker::Endpoint>>,
    tunnel_protocols: Option<Protocols>,
    tracker_protocols: Option<Protocols>,
    enable_utp: Option<bool>,
    use_upnp: Option<bool>,
    external_port: Option<u16>,
    upnp_lease_duration: Option<u32>,
    upnp_ssdp_address: Option<nat::SsdpAddress>,
    upnp_timeout: Option<f64>,
    natpmp_gateway: Option<Ipv4Addr>,
    natpmp_port: Option<u16>,
    tunnel_compress_stream: Option<bool>,
    tunnel_compress_delay_size: Option<usize>,
    tunnel_compress_delay_time: Option<u64>,
    enable_dht: Option<bool>,
    use_dht: Option<bool>,
    dht_port: Option<u16>,
    dht_refresh_interval: Option<f64>,
    dht_query_timeout: Option<f64>,
    dht_bootstrap_nodes: Option<Vec<String>>,
    webui: Option<WebUi>,
}

#[derive(Default, Deserialize)]
struct FolderDefaults {
    lan_discovery_mode: Option<u8>,
    use_tracker: Option<bool>,
    use_relay: Option<bool>,
    use_dht: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Protocols {
    List(Vec<String>),
    Text(String),
}

impl Protocols {
    fn allows(list: Option<&Self>, name: &str) -> bool {
        let matches = |value: &str| value.trim().eq_ignore_ascii_case(name);
        match list {
            None => true,
            Some(Self::List(list)) => list.iter().any(|value| matches(value)),
            Some(Self::Text(list)) => list.split([',', ';']).any(matches),
        }
    }
}

#[derive(Deserialize)]
struct StartupFolder {
    dir: PathBuf,
    secret: Option<String>,
    known_hosts: Option<Value>,
    search_lan: Option<bool>,
    #[serde(alias = "search_dht")]
    use_dht: Option<bool>,
    use_tracker: Option<bool>,
    use_relay_server: Option<bool>,
    overwrite_changes: Option<bool>,
    use_sync_trash: Option<bool>,
    selective_sync: Option<bool>,
    enable_placeholders: Option<bool>,
}

#[derive(Clone, Default, Deserialize)]
struct WebUi {
    context: Option<String>,
    listen: Option<String>,
    api_key: Option<String>,
    login: Option<String>,
    password: Option<String>,
    #[serde(alias = "password_hash_unified")]
    password_hash: Option<String>,
    #[serde(rename = "password_hash_salt_unified")]
    password_salt: Option<String>,
    #[serde(default)]
    force_https: bool,
    ssl_certificate: Option<PathBuf>,
    ssl_private_key: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KnownHost {
    host: String,
    port: u16,
}

impl KnownHost {
    fn parse(text: &str) -> Result<Self> {
        let (host, port) = text
            .rsplit_once(':')
            .context("expected host:port address")?;
        Ok(Self {
            host: host.trim_matches(['[', ']']).to_owned(),
            port: port.parse()?,
        })
    }

    fn id(&self) -> String {
        hex::encode(sha1(&[
            self.host.as_bytes(),
            b":",
            self.port.to_string().as_bytes(),
        ]))
    }

    fn addresses(&self) -> io::Result<impl Iterator<Item = SocketAddr>> {
        (self.host.as_str(), self.port).to_socket_addrs()
    }

    fn view(&self) -> Value {
        json!({"id": self.id(), "host": self.host, "port": self.port})
    }

    fn format(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl From<SocketAddr> for KnownHost {
    fn from(address: SocketAddr) -> Self {
        let host = match address {
            SocketAddr::V6(address) if address.scope_id() != 0 => {
                format!("{}%{}", address.ip(), address.scope_id())
            }
            _ => address.ip().to_string(),
        };
        Self {
            host,
            port: address.port(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Registration {
    path: PathBuf,
    secret: String,
    #[serde(default)]
    local_id: Option<String>,
    #[serde(default)]
    native_link: Option<(String, i64)>,
    #[serde(default)]
    native_pending: bool,
    hosts: Vec<KnownHost>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    disconnected: bool,
    #[serde(default)]
    job: Option<String>,
    #[serde(default)]
    master: bool,
    #[serde(flatten)]
    prefs: Preferences,
}

impl Registration {
    fn user_share(&self) -> bool {
        self.job.is_none() && !self.master
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct State {
    peer: PeerId,
    paused: bool,
    #[serde(default)]
    settings: Option<Settings>,
    folders: BTreeMap<String, Registration>,
    #[serde(default)]
    jobs: BTreeMap<String, Job>,
    #[serde(default)]
    master: Option<String>,
}

struct Registered {
    persisted: State,
    folders: BTreeMap<String, Arc<Folder>>,
}

fn open_registration(
    storage: &Path,
    registration: &Registration,
    key: ShareKey,
    peer: PeerId,
    extended: bool,
    prefs: Preferences,
    posix_fs_acl_mode: u8,
) -> Result<Folder> {
    let root = registration.path.clone();
    let id = registration
        .local_id
        .as_ref()
        .context("missing v1 folder ID")?;
    Folder::new_stored(
        root,
        key,
        peer,
        extended,
        prefs,
        crate::folder::StoredIndex {
            state: storage.to_path_buf(),
            id: id.clone(),
        },
    )
    .map(|folder| {
        folder.with_posix_acl_mode(if registration.user_share() {
            posix_fs_acl_mode
        } else {
            0
        })
    })
}

struct Node {
    storage: PathBuf,
    directory: PathBuf,
    peer_endpoint: SocketAddr,
    http_endpoint: SocketAddr,
    peer: PeerId,
    paused: Arc<AtomicBool>,
    stopping: AtomicBool,
    external_port: u16,
    mapping_enabled: bool,
    mapping: Mutex<Option<nat::Mapping>>,
    network: Mutex<BTreeSet<(String, IpAddr)>>,
    network_reloads: AtomicUsize,
    changes: (Mutex<u64>, Condvar),
    registered: Mutex<Registered>,
    job_operations: Mutex<()>,
    folder_defaults: Preferences,
    verify_job_downloads: bool,
    advanced: Mutex<advanced::Shares>,
    contacts: Mutex<Contacts>,
    max_parallel_peers: usize,
    relay_fallback_delay: Duration,
    direct_upgrade_interval: Duration,
    sync_interval: Duration,
    discovered_peers: Mutex<Discovered>,
    self_endpoints: Mutex<discovery::SelfEndpoints>,
    lan_discovered_peers: Mutex<Discovered>,
    peer_history: Arc<Mutex<PeerHistory>>,
    diagnostics: Arc<diagnostics::Diagnostics>,
    sync_max_time_diff: u64,
    relay_clients: Mutex<Vec<Arc<relay::Client>>>,
    tracker_configured: bool,
    tcp_enabled: bool,
    utp: Option<Arc<utp::Endpoint>>,
    utp_tunnels: bool,
    utp_tracker: bool,
    tcp_tracker: bool,
    relay_enabled: bool,
    compression: CompressionConfig,
    link_url: Option<url::Url>,
    dht_port: u16,
    dht_size: Arc<AtomicUsize>,
    dht_bootstrap: Vec<String>,
    dht_configured: Mutex<Vec<SocketAddr>>,
    incoming: AtomicUsize,
    extended_attributes: bool,
    ignore_symlinks: bool,
    posix_fs_acl_mode: u8,
    rates: Arc<Rates>,
    verbose: bool,
}

struct CompressionConfig {
    enabled: bool,
    threshold: usize,
    delay_micros: u64,
}

type PeerHistory = BTreeMap<(Vec<u8>, PeerId), PeerStatus>;

struct PeerStatus {
    name: Option<String>,
    sessions: usize,
    direct_sessions: usize,
    last_seen: i64,
    transport: &'static str,
    address: Option<SocketAddr>,
    last_direct: Option<Instant>,
    last_reconciled: Option<Instant>,
}

fn peer_contact_status(
    history: &PeerHistory,
    share: &[u8],
    peer: Option<PeerId>,
) -> (bool, bool, Option<Instant>) {
    peer.and_then(|peer| {
        let status = history.get(&(share.to_vec(), peer))?;
        Some((
            status.sessions != 0,
            status.sessions != 0 && status.direct_sessions == 0,
            status.last_direct,
        ))
    })
    .unwrap_or_default()
}

/// The authenticated session already decided whether its failure was
/// actionable for the folder. Preserve that decision through connect().
#[derive(Debug)]
struct PeerSessionFailure(String);
impl std::fmt::Display for PeerSessionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Render diagnostics as a single bounded stderr line, without interpreting
/// peer-controlled text as terminal control characters.
fn verbose_peer_error(error: &anyhow::Error) -> String {
    if let Some(opening) = error.downcast_ref::<crate::wire::InvalidOpeningLength>() {
        return format!("{error}: length={} prefix=0x{:08x}", opening.0, opening.0);
    }
    let text = format!("{error:#}");
    let mut safe = String::new();
    for ch in text.chars().take(512) {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            safe.extend(ch.escape_default());
        } else {
            safe.push(ch);
        }
    }
    if text.chars().count() > 512 {
        safe.push_str("...");
    }
    // Preserve the I/O kind even when the underlying error has its own text.
    if let Some(io) = error.downcast_ref::<io::Error>() {
        format!("{:?}: {safe}", io.kind())
    } else {
        safe
    }
}

struct SessionExit {
    started: Instant,
    transport: &'static str,
    incoming: bool,
    peer_tag: String,
    address: Option<SocketAddr>,
}

impl SessionExit {
    fn new(tunnel: &Tunnel, incoming: bool) -> Self {
        Self {
            started: Instant::now(),
            transport: tunnel.transport(),
            incoming,
            peer_tag: hex::encode(&tunnel.remote[..4]),
            address: tunnel.address(),
        }
    }

    fn summary(&self, result: &Result<bool>) -> String {
        let direction = if self.incoming { "inbound" } else { "outbound" };
        let address = self
            .address
            .map_or_else(|| "unknown".to_owned(), |addr| addr.to_string());
        let outcome = match result {
            Ok(_) => "ok".to_owned(),
            Err(error) => format!("error: {}", verbose_peer_error(error)),
        };
        format!(
            "Peer session ended: transport={} direction={direction} peer={} remote={address} elapsed_ms={} outcome={outcome}",
            self.transport,
            self.peer_tag,
            self.started.elapsed().as_millis(),
        )
    }
}

// Contact health is not the UI's five-second online indicator. Allow
// three missed idle polls and a bounded in-flight operation, but never
// let a stale or merely discovered peer mask a folder-wide outage.
fn healthy_peer(peer: &PeerStatus, now: Instant) -> bool {
    let grace = 3 * crate::peer::MAX_IDLE_POLL
        + if peer.sessions > 0 {
            crate::wire::OPERATION_TIMEOUT
        } else {
            crate::wire::IO_TIMEOUT
        };
    peer.last_reconciled
        .is_some_and(|last| now.saturating_duration_since(last) < grace)
}

fn alternate_healthy_peer(
    history: &PeerHistory,
    share: &[u8],
    failed: Option<PeerId>,
    failed_addresses: &[SocketAddr],
    now: Instant,
) -> bool {
    history.iter().any(|((id, peer_id), peer)| {
        id == share
            && Some(*peer_id) != failed
            && !peer
                .address
                .is_some_and(|address| failed_addresses.contains(&address))
            && healthy_peer(peer, now)
    })
}

fn redundant_peer_error(
    history: &PeerHistory,
    id: &(Vec<u8>, PeerId),
    error: &anyhow::Error,
) -> bool {
    error.is::<crate::wire::PeerTransientIo>()
        && alternate_healthy_peer(history, &id.0, Some(id.1), &[], Instant::now())
}

type ContactKey = (String, String, bool);
type ContactRevision = (u64, u64, usize, bool, bool);
type RelayContactKey = (String, PeerId);
const OUTBOUND_IDLE_WARMUP: Duration = Duration::from_secs(6);

#[derive(Default)]
struct Contacts {
    active: HashSet<ContactKey>,
    started: HashMap<ContactKey, ContactAttempt>,
    // Do not spawn simultaneous workers for different advertised direct
    // routes of one identified peer. Anonymous/manual addresses remain
    // independent, and the lease is released before relay fallback.
    active_direct: HashMap<RelayContactKey, ContactKey>,
    // A relay reaches a peer ID, not one of its advertised addresses.
    // Keep its lease and idle/backoff history independent of direct routes.
    relays: HashMap<RelayContactKey, ContactAttempt>,
    active_relays: HashSet<RelayContactKey>,
    // Last successful outbound direct route. Keep it preferred between polls,
    // but discard it on failure or when its discovery disappears.
    preferred_direct: HashMap<RelayContactKey, ContactKey>,
}

impl Contacts {
    fn has_capacity(&self, share: &str, per_share: usize) -> bool {
        self.active.len() + self.active_relays.len() < MAX_CONNECTIONS
            && self.active.iter().filter(|(id, _, _)| id == share).count()
                + self
                    .active_relays
                    .iter()
                    .filter(|(id, _)| id == share)
                    .count()
                < per_share
    }

    fn finish_direct(
        &mut self,
        key: &ContactKey,
        owner: Option<&RelayContactKey>,
        now: Instant,
        revision: ContactRevision,
        current: ContactRevision,
        outcome: DirectOutcome,
    ) {
        self.active.remove(key);
        self.release_direct(key, owner);
        // A skipped dial is not a successful or failed contact. In particular
        // it must not clear a failure or restart idle polling.
        if current.2 != revision.2 && !matches!(outcome, DirectOutcome::Reconciled { .. }) {
            self.started.remove(key);
            if outcome == DirectOutcome::Failed {
                if let Some(owner) =
                    owner.filter(|owner| self.preferred_direct.get(*owner) == Some(key))
                {
                    self.preferred_direct.remove(owner);
                }
            }
            return;
        }
        if outcome == DirectOutcome::Skipped {
            return;
        }
        if let Some(owner) = owner {
            if matches!(outcome, DirectOutcome::Reconciled { .. }) {
                self.preferred_direct.insert(owner.clone(), key.clone());
            } else if self.preferred_direct.get(owner) == Some(key) {
                self.preferred_direct.remove(owner);
            }
        }
        let attempt = self
            .started
            .entry(key.clone())
            .or_insert_with(|| ContactAttempt::new(now));
        attempt.started = now;
        match outcome {
            DirectOutcome::Skipped => unreachable!(),
            DirectOutcome::Failed => attempt.finish(now, false),
            DirectOutcome::Reconciled { idle: true } if revision == current => {
                attempt.finish_idle(now, revision);
            }
            DirectOutcome::Reconciled { .. } => attempt.finish(now, true),
        }
    }

    fn begin_direct(&mut self, key: &ContactKey, peer: Option<PeerId>) -> bool {
        let owner = peer.map(|peer| (key.0.clone(), peer));
        if owner
            .as_ref()
            .is_some_and(|owner| self.active_direct.contains_key(owner))
            || !self.active.insert(key.clone())
        {
            return false;
        }
        if let Some(owner) = owner {
            self.active_direct.insert(owner, key.clone());
        }
        true
    }

    fn release_direct(&mut self, key: &ContactKey, owner: Option<&RelayContactKey>) {
        if let Some(owner) = owner {
            // The old worker may have switched to relay and another direct
            // route may already own this peer. Only release our own lease.
            if self.active_direct.get(owner) == Some(key) {
                self.active_direct.remove(owner);
            }
        }
    }

    fn forget_failed_route(&mut self, key: &ContactKey) {
        // An active attempt is already testing reachability. Successful idle
        // contacts retain their polling cadence even on a fresh announcement.
        if !self.active.contains(key)
            && self
                .started
                .get(key)
                .is_some_and(|attempt| attempt.failures > 0)
        {
            self.started.remove(key);
        }
    }

    fn forget_inactive_failures(&mut self) {
        let active = &self.active;
        self.started
            .retain(|key, attempt| active.contains(key) || attempt.failures == 0);
    }

    fn begin_relay(
        &mut self,
        key: &RelayContactKey,
        now: Instant,
        revision: ContactRevision,
    ) -> bool {
        if self.relays.len() >= 8192 && !self.relays.contains_key(key) {
            let active = &self.active_relays;
            self.relays.retain(|key, attempt| {
                active.contains(key)
                    || now.saturating_duration_since(attempt.started) < Duration::from_secs(600)
            });
            if self.relays.len() >= 8192 {
                return false;
            }
        }
        let attempt = self
            .relays
            .entry(key.clone())
            .or_insert_with(|| ContactAttempt::new(now));
        if self.active_relays.contains(key)
            || attempt.waiting(now)
            || attempt.idle_waiting(now, revision)
        {
            return false;
        }
        self.active_relays.insert(key.clone());
        attempt.started = now;
        true
    }

    fn finish_relay(
        &mut self,
        key: &RelayContactKey,
        now: Instant,
        revision: ContactRevision,
        unchanged: bool,
        result: &Result<Option<bool>>,
    ) {
        self.active_relays.remove(key);
        if let Some(attempt) = self.relays.get_mut(key) {
            if unchanged && matches!(result, Ok(Some(true))) {
                attempt.finish_idle(now, revision);
            } else {
                attempt.finish(now, matches!(result, Ok(Some(_))));
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectOutcome {
    Skipped,
    Failed,
    Reconciled { idle: bool },
}

const MAX_CONTACT_BACKOFF_SECS: u64 = 300;
const MAX_DIRECT_UPGRADE_SHIFT: u32 = 5;

struct ContactAttempt {
    started: Instant,
    failures: u32,
    retry_at: Option<Instant>,
    idle: Option<(ContactRevision, u8, Instant, Instant)>,
}

impl ContactAttempt {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            failures: 0,
            retry_at: None,
            idle: None,
        }
    }

    fn finish(&mut self, now: Instant, succeeded: bool) {
        self.idle = None;
        if succeeded {
            self.failures = 0;
            self.retry_at = None;
        } else {
            self.failures = (self.failures + 1).min(9);
            // Match the Python direct-contact retry range (capped at 5 minutes).
            self.retry_at = Some(
                now + Duration::from_secs((1u64 << self.failures).min(MAX_CONTACT_BACKOFF_SECS)),
            );
        }
    }

    fn direct_upgrade_delay(&self, base: Duration) -> Duration {
        if base.is_zero() || self.failures == 0 {
            return base;
        }
        let scale = 1u32 << self.failures.min(MAX_DIRECT_UPGRADE_SHIFT);
        let ceiling = Duration::from_secs(MAX_CONTACT_BACKOFF_SECS).max(base);
        base.saturating_mul(scale).min(ceiling)
    }

    fn finish_idle(&mut self, now: Instant, revision: ContactRevision) {
        let previous = self
            .idle
            .filter(|(previous, _, _, _)| *previous == revision);
        let first = previous.map_or(now, |(_, _, _, first)| first);
        let (streak, due) = if now.saturating_duration_since(first) < OUTBOUND_IDLE_WARMUP {
            // An unchanged snapshot can occur during a burst of peer
            // publications. Keep normal polling until it stays quiet.
            (0, now)
        } else {
            let streak = previous.map_or(1, |(_, count, _, _)| count.saturating_add(1).min(2));
            (streak, now + crate::peer::idle_poll(streak))
        };
        self.failures = 0;
        self.retry_at = None;
        self.idle = Some((revision, streak, due, first));
    }

    fn idle_waiting(&self, now: Instant, revision: ContactRevision) -> bool {
        self.idle
            .is_some_and(|(previous, _, due, _)| previous == revision && now < due)
    }

    fn waiting(&self, now: Instant) -> bool {
        self.retry_at.is_some_and(|retry_at| now < retry_at)
    }
}

struct Contact<'a> {
    id: &'a str,
    host: KnownHost,
    folder: &'a Arc<Folder>,
    peer: Option<PeerId>,
    utp_only: bool,
    tracker_seen: Option<Instant>,
    standard_lan: bool,
    // Anonymous DHT contacts differ from explicitly configured known hosts.
    dht_only: bool,
}

impl Contact<'_> {
    fn key(&self) -> ContactKey {
        (self.id.to_owned(), self.host.id(), self.utp_only)
    }
}

impl Node {
    fn load(
        storage: PathBuf,
        directory: PathBuf,
        extended_attributes: bool,
        settings: Settings,
        peer_endpoint: SocketAddr,
        http_endpoint: SocketAddr,
        options: &Options,
        config: &Config,
        dht: Option<&Dht>,
        dht_bootstrap: Vec<String>,
        sync_interval: Duration,
        utp: Option<Arc<utp::Endpoint>>,
    ) -> Result<Self> {
        let posix_fs_acl_mode = config.posix_fs_acl_mode;
        let compression = CompressionConfig {
            enabled: config.tunnel_compress_stream.unwrap_or_default(),
            threshold: config.tunnel_compress_delay_size.unwrap_or(102400),
            delay_micros: config.tunnel_compress_delay_time.unwrap_or(10000),
        };
        ensure!(
            compression.threshold > 0,
            "tunnel_compress_delay_size must be positive"
        );
        let mut persisted = sqlite_store::SqliteStore::open(&storage)?.load_v1(settings.clone())?;
        let mut folders = BTreeMap::new();
        for (id, registration) in &persisted.folders {
            let key = ShareKey::parse(&registration.secret)?;
            ensure!(
                hex::encode(&key.share) == *id,
                "invalid persisted folder ID"
            );
            if registration.disconnected {
                continue;
            }
            let prefs = Preferences {
                ignore_symlinks: config.ignore_symlinks.unwrap_or(false),
                ..registration.prefs.clone()
            };
            let folder = open_registration(
                &storage,
                registration,
                key,
                persisted.peer,
                extended_attributes && registration.user_share(),
                prefs,
                posix_fs_acl_mode,
            )?;
            folder.revalidate_staged_pieces()?;
            folders.insert(id.clone(), Arc::new(folder));
        }
        let effective = persisted.settings.get_or_insert(settings);
        ensure!(
            effective.job_ttl <= jobs::MAX_TTL,
            "invalid transfer lifetime"
        );
        let rates = Rates::new(effective.download, effective.upload)?;
        let advanced = advanced::Shares::load(
            &storage,
            persisted.peer,
            extended_attributes,
            posix_fs_acl_mode,
        )?;
        let utp_tunnels = Protocols::allows(config.tunnel_protocols.as_ref(), "utp");
        let utp_tracker = Protocols::allows(config.tracker_protocols.as_ref(), "utp");
        let max_parallel_peers = outbound_peer_limit(config.max_parallel_peers)?;
        let relay_fallback = config.relay_fallback_delay.unwrap_or(5.0);
        let direct_upgrade = config.direct_upgrade_interval.unwrap_or(10.0);
        ensure!(
            (0.0..=86400.0).contains(&relay_fallback) && (0.0..=86400.0).contains(&direct_upgrade),
            "invalid relay fallback or direct upgrade interval"
        );
        sqlite_store::SqliteStore::open(&storage)?.save_v1(&persisted)?;
        Ok(Self {
            diagnostics: Arc::new(diagnostics::Diagnostics::new(&storage)?),
            storage,
            directory,
            peer_endpoint,
            http_endpoint,
            peer: persisted.peer,
            paused: Arc::new(AtomicBool::new(persisted.paused)),
            stopping: AtomicBool::new(false),
            external_port: config.external_port.unwrap_or_default(),
            mapping_enabled: config.use_upnp.unwrap_or(false),
            mapping: Mutex::new(None),
            network: Mutex::new(crate::lan::interfaces()),
            network_reloads: AtomicUsize::new(0),
            changes: (Mutex::new(0), Condvar::new()),
            registered: Mutex::new(Registered { persisted, folders }),
            job_operations: Mutex::new(()),
            folder_defaults: Preferences {
                searchlan: true,
                searchdht: config
                    .folder_defaults
                    .use_dht
                    .or(config.use_dht)
                    .unwrap_or_default(),
                usetracker: config.folder_defaults.use_tracker.unwrap_or_default(),
                relay: config.folder_defaults.use_relay.unwrap_or_default(),
                ..Preferences::default()
            },
            verify_job_downloads: config.transfer_job_verify_downloaded_files.unwrap_or(true),
            advanced: Mutex::new(advanced),
            contacts: Mutex::new(Contacts::default()),
            max_parallel_peers,
            relay_fallback_delay: Duration::from_secs_f64(relay_fallback),
            direct_upgrade_interval: Duration::from_secs_f64(direct_upgrade),
            sync_interval,
            discovered_peers: Mutex::new(Discovered::new()),
            self_endpoints: Mutex::default(),
            lan_discovered_peers: Mutex::new(Discovered::new()),
            peer_history: Arc::new(Mutex::new(BTreeMap::new())),
            sync_max_time_diff: config.sync_max_time_diff.unwrap_or_default(),
            relay_clients: Mutex::new(Vec::new()),
            tracker_configured: config.sync_conf_url.is_some()
                || config
                    .trackers
                    .as_ref()
                    .or(config.folder_config.trackers.as_ref())
                    .is_some_and(|endpoints| !endpoints.is_empty()),
            tcp_enabled: Protocols::allows(config.tunnel_protocols.as_ref(), "tcp"),
            relay_enabled: Protocols::allows(config.tunnel_protocols.as_ref(), "relay"),
            utp,
            utp_tunnels,
            utp_tracker,
            tcp_tracker: Protocols::allows(config.tracker_protocols.as_ref(), "tcp"),
            compression,
            link_url: options
                .link_url
                .as_deref()
                .or(config.link_url.as_deref())
                .map(links::base)
                .transpose()?,
            dht_port: dht.map_or(0, |dht| dht.endpoint().port()),
            dht_size: dht.map(Dht::size).unwrap_or_default(),
            dht_bootstrap,
            dht_configured: Mutex::new(Vec::new()),
            incoming: AtomicUsize::new(0),
            extended_attributes,
            ignore_symlinks: config.ignore_symlinks.unwrap_or(false),
            posix_fs_acl_mode,
            rates: Arc::new(rates),
            verbose: options.verbose || std::env::var_os("RUSTLE_SYNC_DEBUG").is_some(),
        })
    }

    fn persist(&self, state: &State) -> Result<()> {
        sqlite_store::SqliteStore::open(&self.storage)?.save_v1(state)
    }

    fn add(&self, input: &AddFolder) -> Result<Arc<Folder>> {
        let root = input.path.canonicalize().context("folder must exist")?;
        ensure!(
            root.starts_with(&self.directory),
            "folder is outside the configured directory root"
        );
        ensure!(
            !root.starts_with(&self.storage) && !self.storage.starts_with(&root),
            "folder and daemon storage must be separate"
        );
        ensure!(
            input.master != Some(true),
            "add identity keys through the master endpoint"
        );
        let secret = input
            .secret
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let explicit_link = input
            .link
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let secret_is_link = secret
            .is_some_and(|value| value.starts_with("http://") || value.starts_with("https://"));
        let link_text = explicit_link.or(secret.filter(|_| secret_is_link));
        if let (Some(link), Some(secret)) = (link_text, secret) {
            ensure!(secret == link, "provide a link or a key");
        }
        let link = link_text.map(links::parse_folder).transpose()?;
        let (key, link_name, link_hosts) = match link {
            Some(link) => (link.key, link.name, link.hosts),
            None => (
                match secret {
                    Some(secret) => ShareKey::parse(secret)?,
                    None => ShareKey::generate(input.version, input.encrypted)?,
                },
                None,
                Vec::new(),
            ),
        };
        ensure!(
            key.kind != b'M',
            "add identity keys through the master endpoint"
        );
        let mut prefs = Preferences {
            overwrite: key.kind == b'F',
            ..self.folder_defaults.clone()
        }
        .update(&input.prefs)?;
        prefs.ignore_symlinks = self.ignore_symlinks;
        if let Some(selective) = input.selective {
            prefs.selective = selective;
        }
        ensure!(prefs.transferpriority < 5, "invalid transfer priority");
        ensure!(
            !prefs.selective || key.kind != b'F',
            "selective sync is unavailable for F shares"
        );
        let id = hex::encode(&key.share);
        let mut state = self.registered.lock().unwrap();
        if self.master_share_removed(&state, &id)? {
            return Err(RequestError(
                409,
                "This share was removed from My Devices; use a new share key",
            )
            .into());
        }
        ensure!(
            state.folders.len() < MAX_FOLDERS,
            "too many registered folders"
        );
        ensure!(
            !state.folders.contains_key(&id),
            "this share is already registered"
        );
        ensure!(
            !state
                .folders
                .values()
                .any(|other| other.root.starts_with(&root) || root.starts_with(&other.root)),
            "folder overlaps an existing share"
        );
        ensure!(
            !self.advanced.lock().unwrap().overlaps(&root),
            "folder overlaps an advanced share"
        );
        if !input.force && fs::read_dir(&root)?.next().transpose()?.is_some() {
            return Err(NonemptyDirectory(if key.signer.is_some() { 105 } else { 106 }).into());
        }
        let previous = state
            .persisted
            .folders
            .get(&id)
            .filter(|old| old.path == root && old.secret == key.text);
        let name = input.name.clone().or(link_name).unwrap_or_else(|| {
            root.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        });
        ensure!(
            matches!(key.kind, b'A' | b'B' | b'G' | b'H' | b'D' | b'E' | b'F'),
            "unsupported standard share key"
        );
        let entry = Registration {
            native_pending: false,
            native_link: None,
            local_id: Some(
                previous
                    .and_then(|old| old.local_id.clone())
                    .unwrap_or_else(|| (u64::from_le_bytes(random()) >> 1).to_string()),
            ),
            path: root.clone(),
            secret: key.text.clone(),
            name,
            hosts: {
                let supplied = input
                    .known_hosts
                    .as_ref()
                    .map(master::known_hosts)
                    .transpose()?;
                let mut hosts = link_hosts
                    .iter()
                    .map(|text| KnownHost::parse(text))
                    .collect::<Result<Vec<_>>>()?;
                if let Some(supplied) = supplied {
                    for host in supplied {
                        if !hosts.iter().any(|existing| existing.id() == host.id()) {
                            hosts.push(host);
                        }
                    }
                    hosts
                } else if hosts.is_empty() {
                    previous.map(|old| old.hosts.clone()).unwrap_or_default()
                } else {
                    hosts
                }
            },
            disconnected: false,
            job: None,
            master: false,
            prefs: prefs.clone(),
        };
        let folder = Arc::new(open_registration(
            &self.storage,
            &entry,
            key,
            self.peer,
            self.extended_attributes,
            prefs,
            self.posix_fs_acl_mode,
        )?);
        let mut next = state.persisted.clone();
        next.folders.insert(id.clone(), entry);
        self.persist(&next)?;
        state.persisted = next;
        state.folders.insert(id, Arc::clone(&folder));
        self.wake_sync();
        Ok(folder)
    }

    fn configure_shares(&self, config: &Config) -> Result<()> {
        for share in config.shared_folders.as_deref().unwrap_or_default() {
            let secret = share
                .secret
                .as_ref()
                .context("startup share requires a secret")?;
            let key = ShareKey::parse(secret)?;
            let id = hex::encode(&key.share);
            {
                let state = self.registered.lock().unwrap();
                if state.persisted.folders.contains_key(&id)
                    || self.master_share_removed(&state, &id)?
                {
                    continue;
                }
            }
            self.add(&AddFolder {
                path: share.dir.clone(),
                secret: Some(secret.clone()),
                known_hosts: share.known_hosts.clone(),
                link: None,
                version: None,
                encrypted: None,
                master: None,
                name: None,
                selective: share.selective_sync,
                // Explicit startup configuration intentionally registers existing data.
                force: true,
                prefs: json!({
                    "searchlan": share.search_lan.unwrap_or(self.folder_defaults.searchlan),
                    "searchdht": share.use_dht.unwrap_or(self.folder_defaults.searchdht),
                    "usetracker": share.use_tracker.unwrap_or(self.folder_defaults.usetracker),
                    "relay": share.use_relay_server.unwrap_or(self.folder_defaults.relay),
                    "override": share.overwrite_changes.unwrap_or(key.kind == b'F'),
                    "deletetotrash": share.use_sync_trash.unwrap_or(true),
                    "placeholders": share.enable_placeholders.unwrap_or_default(),
                }),
            })?;
        }
        if (config.master_secret.is_some() || config.identity.is_some())
            && self.registered.lock().unwrap().persisted.master.is_none()
        {
            self.master(
                &Method::Post,
                &[],
                json!({"secret": config.master_secret, "name": config.identity,
                "known_hosts": config.master_hosts.as_ref().cloned().unwrap_or(json!([])),
                "searchlan": config.master_search_lan.unwrap_or(true),
                "searchdht": config.master_use_dht.unwrap_or(self.folder_defaults.searchdht),
                "usetracker": config.master_use_tracker.unwrap_or(self.folder_defaults.usetracker),
                "relay": config.master_use_relay.unwrap_or(self.folder_defaults.relay)}),
            )?;
        }
        Ok(())
    }

    fn incoming(self: Arc<Self>, peer: TcpListener) {
        for stream in peer.incoming() {
            match stream {
                Ok(stream) if self.tcp_enabled => self.start_incoming(stream.into(), None),
                Ok(_) => {}
                Err(error) => self.log(Err(error.into())),
            }
        }
    }

    fn start_incoming(self: &Arc<Self>, stream: Stream, expected: Option<PeerId>) {
        if self.incoming.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            self.incoming.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let node = Arc::clone(self);
        thread::spawn(move || {
            let result = node.accept(stream, expected);
            node.incoming.fetch_sub(1, Ordering::AcqRel);
            node.log(result);
        });
    }

    fn accept(self: &Arc<Self>, mut stream: Stream, expected: Option<PeerId>) -> Result<()> {
        if stream.standard_tls_opening()? {
            ensure!(expected.is_none(), "standard TLS-PSK requires direct TCP");
            return self.accept_standard_tls(stream.into_tcp()?);
        }
        let prefix = stream.prefix()?;
        if prefix != *b"RESS" {
            ensure!(expected.is_none(), "advanced shares require direct TCP");
            if crate::wire::is_bittorrent_opening(&prefix) {
                return Ok(());
            }
            let (socket, share) = stream.advanced_opening(prefix)?;
            return self.accept_advanced(socket, share);
        }
        let mut selected = None;
        let mut tunnel = Tunnel::accept(stream, self.peer, |share| {
            if self.paused.load(Ordering::Acquire) {
                return None;
            }
            let state = self.registered.lock().unwrap();
            let id = hex::encode(share);
            if expected.is_some()
                && !state
                    .persisted
                    .folders
                    .get(&id)
                    .is_some_and(|entry| entry.prefs.relay)
            {
                return None;
            }
            if let Some(folder) = state.folders.get(&id).filter(|folder| folder.running()) {
                selected = Some(Arc::clone(folder));
                return Some(folder.credential());
            }
            drop(state);
            expected
                .is_none()
                .then(|| self.invitation_credential(share))
                .flatten()
        })?;
        ensure!(
            expected.is_none_or(|peer| peer == tunnel.remote),
            "relay peer ID differs from the tunnel peer ID"
        );
        let Some(folder) = selected else {
            return self.serve_invitation(tunnel);
        };
        self.configure_tunnel(&mut tunnel);
        self.sync_session(tunnel, folder, true).map(|_| ())
    }

    fn standard_psk_folder(&self, share: &[u8]) -> Option<Arc<Folder>> {
        if self.paused.load(Ordering::Acquire) {
            return None;
        }
        let state = self.registered.lock().unwrap();
        let id = hex::encode(share);
        if !state
            .persisted
            .folders
            .get(&id)
            .is_some_and(Registration::user_share)
        {
            return None;
        }
        state
            .folders
            .get(&id)
            .filter(|folder| folder.running() && matches!(folder.key.kind, b'A' | b'B'))
            .cloned()
    }

    fn accept_standard_tls(self: &Arc<Self>, socket: TcpStream) -> Result<()> {
        use crate::socket_wait::{self, Interest};
        use data_encoding::BASE32_NOPAD;
        use openssl::dh::Dh;
        use openssl::ssl::{
            ErrorCode, Ssl, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode,
            SslStream, SslVersion,
        };

        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(15)))?;
        let mut context = SslContextBuilder::new(SslMethod::tls_server())?;
        context.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        context.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        context.set_cipher_list("DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-GCM-SHA384")?;
        let params = Dh::params_from_pem(include_bytes!("ffdhe2048.pem"))?;
        context.set_tmp_dh(&params)?;
        context.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
        context.set_session_cache_mode(SslSessionCacheMode::OFF);
        let selected = Arc::new(Mutex::new(None::<Arc<Folder>>));
        let result = Arc::clone(&selected);
        let node = Arc::clone(self);
        context.set_psk_server_callback(move |_, identity, psk| {
            let mut selected = result.lock().unwrap();
            *selected = None;
            let Some(identity) = identity.filter(|identity| identity.len() == 32) else {
                return Ok(0);
            };
            let Ok(share) = BASE32_NOPAD.decode(identity) else {
                return Ok(0);
            };
            if BASE32_NOPAD.encode(&share).as_bytes() != identity {
                return Ok(0);
            }
            let Some(folder) = node.standard_psk_folder(&share) else {
                return Ok(0);
            };
            let password = &folder.key.password;
            if password.len() != 20 || psk.len() < password.len() {
                return Ok(0);
            }
            psk[..password.len()].copy_from_slice(password);
            *selected = Some(Arc::clone(&folder));
            Ok(password.len())
        });
        // OpenSSL's blocking read timeout is per operation; enforce one
        // monotonic deadline even if a ClientHello is split across TCP reads.
        socket.set_nonblocking(true)?;
        let mut tls = SslStream::new(Ssl::new(&context.build())?, socket)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            ensure!(
                Instant::now() < deadline
                    && !self.stopping.load(Ordering::Acquire)
                    && !self.paused.load(Ordering::Acquire),
                "standard TLS-PSK handshake interrupted"
            );
            let flags = match tls.accept() {
                Ok(()) => break,
                Err(error) if error.code() == ErrorCode::WANT_READ => Interest::Read,
                Err(error) if error.code() == ErrorCode::WANT_WRITE => Interest::Write,
                Err(error) => {
                    return Err(anyhow::anyhow!(
                        "standard TLS-PSK authentication failed: {error}"
                    ))
                }
            };
            socket_wait::wait_tcp_until(tls.get_ref(), flags, deadline, || {
                self.stopping.load(Ordering::Acquire) || self.paused.load(Ordering::Acquire)
            })
            .context("standard TLS-PSK handshake interrupted")?;
        }
        tls.get_ref().set_nonblocking(false)?;
        let folder = selected
            .lock()
            .unwrap()
            .take()
            .context("standard TLS-PSK identity unavailable")?;
        ensure!(
            self.standard_psk_folder(&folder.key.share)
                .is_some_and(|active| Arc::ptr_eq(&active, &folder)),
            "standard TLS-PSK share unavailable"
        );
        let mut tunnel = Tunnel::accept_standard_tls(tls, self.peer, &folder.key.share)?;
        ensure!(
            self.standard_psk_folder(&folder.key.share)
                .is_some_and(|active| Arc::ptr_eq(&active, &folder)),
            "standard TLS-PSK share unavailable"
        );
        self.configure_tunnel(&mut tunnel);
        self.sync_session(tunnel, folder, true).map(|_| ())
    }

    fn schedule(self: Arc<Self>, interval: Duration) {
        while !self.stopping.load(Ordering::Acquire) {
            let generation = *self.changes.0.lock().unwrap();
            self.apply_policy(&self.registered.lock().unwrap().persisted);
            if !self.paused.load(Ordering::Acquire) {
                self.log(self.refresh_master());
                self.tick();
                self.schedule_advanced();
            }
            let guard = self.changes.0.lock().unwrap();
            let _wait = self
                .changes
                .1
                .wait_timeout_while(guard, interval, |observed| *observed == generation)
                .unwrap();
        }
    }

    fn wake_sync(&self) {
        let mut generation = self.changes.0.lock().unwrap();
        *generation = generation.wrapping_add(1);
        self.changes.1.notify_all();
    }

    fn watch_network(self: Arc<Self>, interval: Duration) {
        let mut routes = route_snapshot();
        while !self.stopping.load(Ordering::Acquire) {
            thread::sleep(interval);
            let snapshot = crate::lan::interfaces();
            let current_routes = route_snapshot();
            let mut current = self.network.lock().unwrap();
            if *current != snapshot || routes != current_routes {
                *current = snapshot;
                routes = current_routes;
                self.network_reloads.fetch_add(1, Ordering::AcqRel);
                drop(current);
                self.contacts.lock().unwrap().forget_inactive_failures();
                self.wake_sync();
            }
        }
    }

    fn scan_folders(self: Arc<Self>, interval: Duration, notifications: bool) {
        let mut cleanup = std::time::Instant::now();
        let mut next = cleanup;
        let mut roots = BTreeSet::new();
        let mut changed: Option<Option<BTreeSet<PathBuf>>> = None;
        let mut watcher = notifications.then(watch::Watch::new).flatten();
        while !self.stopping.load(Ordering::Acquire) {
            if !self.paused.load(Ordering::Acquire) {
                let (mut folders, retention) = {
                    let state = self.registered.lock().unwrap();
                    (
                        state.folders.values().cloned().collect::<Vec<_>>(),
                        state
                            .persisted
                            .settings
                            .as_ref()
                            .expect("settings initialized")
                            .archive_days,
                    )
                };
                folders.extend(self.advanced.lock().unwrap().mounted());
                folders.retain(|folder| folder.running());
                let active: BTreeSet<_> =
                    folders.iter().map(|folder| folder.root.clone()).collect();
                if let Some(watcher) = &mut watcher {
                    watcher.refresh(active.clone());
                }
                let roots_changed = active != roots;
                let full = roots_changed
                    || std::time::Instant::now() >= next
                    || matches!(changed, Some(None));
                if full || changed.is_some() {
                    let expire = full && std::time::Instant::now() >= cleanup;
                    for folder in folders {
                        if !full
                            && !changed
                                .as_ref()
                                .and_then(Option::as_ref)
                                .is_some_and(|paths| paths.contains(&folder.root))
                        {
                            continue;
                        }
                        let scan = folder.scan();
                        if !roots.contains(&folder.root)
                            || changed.as_ref().is_some_and(|event| {
                                event
                                    .as_ref()
                                    .is_none_or(|paths| paths.contains(&folder.root))
                            })
                        {
                            folder.notify_sync();
                        }
                        let suspect_root = scan
                            .as_ref()
                            .is_err_and(|error| error.is::<crate::folder::RootUnavailable>());
                        if let Some(id) = folder.registration_id() {
                            if let Err(error) = &scan {
                                if error.is::<crate::folder::RootUnavailable>() {
                                    self.diagnostics
                                        .observe_folder_error(id.into(), Some(error));
                                }
                            } else if let Some(message) = folder
                                .install_error_message()
                                .map(str::to_owned)
                                .or_else(|| folder.name_conflict_message())
                            {
                                self.diagnostics.observe_folder_error(
                                    id.into(),
                                    Some(&anyhow::anyhow!(message)),
                                );
                            } else if {
                                let previous = self.diagnostics.folder_error(id);
                                previous == json!(crate::folder::RootUnavailable.to_string())
                                    || previous == json!(crate::folder::NO_CLOBBER_UNSUPPORTED)
                                    || previous.as_str().is_some_and(|message| {
                                        message.starts_with("Cannot store encrypted name:")
                                    })
                            } {
                                self.diagnostics.clear_folder(id);
                            }
                        }
                        self.log(scan.and_then(|_| {
                            folder.finish_cached(|| self.rates.download_commit(&self.paused))
                        }));
                        if expire && !suspect_root {
                            self.log(folder.expire_archive(retention));
                        }
                    }
                    if changed.is_some() || roots_changed {
                        self.wake_sync();
                    }
                    roots = active;
                    if full {
                        next = std::time::Instant::now() + interval;
                    }
                    if expire {
                        cleanup = std::time::Instant::now() + Duration::from_secs(3600);
                    }
                }
            }
            let delay = next
                .saturating_duration_since(std::time::Instant::now())
                .clamp(Duration::from_millis(50), Duration::from_millis(500));
            changed = if let Some(watcher) = &mut watcher {
                let changed = watcher.wait(delay);
                if changed.is_some() {
                    thread::sleep(Duration::from_millis(50));
                }
                changed
            } else {
                thread::sleep(delay);
                None
            };
        }
    }

    fn apply_policy(&self, state: &State) {
        state
            .settings
            .as_ref()
            .expect("settings initialized")
            .apply_policy(self, state.paused);
    }

    fn pause_status(&self) -> Value {
        let state = self.registered.lock().unwrap();
        let state = &state.persisted;
        let rates = state
            .settings
            .as_ref()
            .expect("settings initialized")
            .effective_rates();
        let sources: Vec<_> = [(1, state.paused), (4, rates == (0, 0))]
            .into_iter()
            .filter_map(|(source, enabled)| enabled.then_some(source))
            .collect();
        json!({"paused": !sources.is_empty(), "sources": sources})
    }

    fn tick(self: &Arc<Self>) {
        let state = self.registered.lock().unwrap();
        let mut candidates = self.discovered_contacts(&state);
        for (id, registration) in &state.persisted.folders {
            let Some(folder) = state.folders.get(id).filter(|folder| folder.running()) else {
                continue;
            };
            if !registration.prefs.usehosts {
                continue;
            }
            for host in &registration.hosts {
                candidates.push(Contact {
                    id,
                    host: host.clone(),
                    folder,
                    peer: None,
                    utp_only: false,
                    tracker_seen: None,
                    standard_lan: false,
                    dht_only: false,
                });
            }
        }
        {
            let mut attempts = self.contacts.lock().unwrap();
            if attempts.started.len() >= 8192 {
                let Contacts {
                    active, started, ..
                } = &mut *attempts;
                started.retain(|key, attempt| {
                    state.folders.contains_key(&key.0)
                        && attempt.started.elapsed() < Duration::from_secs(600)
                        || active.contains(key)
                });
            }
            let known_routes: HashSet<_> = candidates
                .iter()
                .filter_map(|candidate| {
                    Some(((candidate.id.to_owned(), candidate.peer?), candidate.key()))
                })
                .collect();
            attempts
                .preferred_direct
                .retain(|peer, route| known_routes.contains(&(peer.clone(), route.clone())));
            candidates.retain(|candidate| {
                candidate.peer.is_none_or(|peer| {
                    attempts
                        .preferred_direct
                        .get(&(candidate.id.to_owned(), peer))
                        .is_none_or(|route| *route == candidate.key())
                })
            });
            candidates.sort_by_cached_key(|contact| {
                attempts
                    .started
                    .get(&contact.key())
                    .map(|attempt| attempt.started)
            });
        }
        for candidate in candidates {
            self.start_contact_using(candidate);
        }
    }

    fn lan_shares(&self) -> Vec<Vec<u8>> {
        if self.paused.load(Ordering::Acquire) {
            return Vec::new();
        }
        let state = self.registered.lock().unwrap();
        state
            .persisted
            .folders
            .iter()
            .filter(|(_, entry)| {
                !entry.disconnected && entry.prefs.searchlan && !entry.prefs.paused
            })
            .map(|(id, _)| state.folders[id].key.share.clone())
            .chain(
                self.advanced
                    .lock()
                    .unwrap()
                    .discovery_shares(false)
                    .into_iter()
                    .map(|(id, _)| id),
            )
            .collect()
    }

    fn discovered(self: &Arc<Self>, share: &[u8], address: SocketAddr, remote: PeerId) {
        if self.paused.load(Ordering::Acquire) {
            return;
        }
        self.advanced_discovered(share, address, remote, false);
        let id = hex::encode(share);
        let state = self.registered.lock().unwrap();
        if state.persisted.folders.get(&id).is_some_and(|entry| {
            !entry.disconnected && entry.prefs.searchlan && !entry.prefs.paused
        }) {
            self.observe_lan_peer(&id, remote, address);
            self.start_contact_using(Contact {
                id: &id,
                host: address.into(),
                folder: &state.folders[&id],
                peer: Some(remote),
                utp_only: false,
                tracker_seen: None,
                standard_lan: state.persisted.folders[&id].user_share(),
                dht_only: false,
            });
        }
    }

    fn start_contact(
        self: &Arc<Self>,
        id: &str,
        host: KnownHost,
        folder: &Arc<Folder>,
        expected: Option<PeerId>,
    ) {
        self.start_contact_using(Contact {
            id,
            host,
            folder,
            peer: expected,
            utp_only: false,
            tracker_seen: None,
            standard_lan: false,
            dht_only: false,
        });
    }

    fn direct_enabled(&self, folder: &Folder, utp_only: bool) -> bool {
        (self.tcp_enabled && !utp_only)
            || (self.utp.is_some() && self.utp_tunnels && folder.key.advanced.is_none())
    }

    fn start_contact_using(self: &Arc<Self>, candidate: Contact<'_>) {
        // Relay is peer-scoped and can be polled independently while every
        // advertised direct route is cooling down. Acquire its lease before
        // spawning, not in a direct worker that might erase retry history.
        self.start_relay_using(&candidate);
        if !self.direct_enabled(candidate.folder, candidate.utp_only) {
            return;
        }
        let key = candidate.key();
        let (active, relaying, _) = self.contact_status(candidate.folder, candidate.peer);
        let revision = self.contact_revision(candidate.folder);
        let mut contacts = self.contacts.lock().unwrap();
        let now = Instant::now();
        let attempt = contacts.started.get(&key);
        let defer = attempt.is_some_and(|a| a.waiting(now))
            || if active {
                !relaying
                    || attempt.is_some_and(|a| {
                        now.saturating_duration_since(a.started)
                            < a.direct_upgrade_delay(self.direct_upgrade_interval)
                    })
            } else {
                attempt.is_some_and(|a| a.idle_waiting(now, revision))
            };
        if defer
            || !contacts.has_capacity(candidate.id, self.max_parallel_peers)
            || !contacts.begin_direct(&key, candidate.peer)
        {
            return;
        }
        let folder = Arc::clone(candidate.folder);
        let Contact {
            host,
            peer,
            utp_only,
            standard_lan,
            dht_only,
            ..
        } = candidate;
        drop(contacts);
        let node = Arc::clone(self);
        node.diagnostics.count_outbound_worker();
        thread::spawn(move || {
            let (outcome, result) = node.connect_direct(
                host,
                Arc::clone(&folder),
                peer,
                utp_only,
                standard_lan,
                dht_only,
            );
            let current = node.contact_revision(&folder);
            let owner = peer.map(|peer| (key.0.clone(), peer));
            node.contacts.lock().unwrap().finish_direct(
                &key,
                owner.as_ref(),
                Instant::now(),
                revision,
                current,
                outcome,
            );
            node.diagnostics.count_direct(outcome);
            node.report_contact_result(&key.0, &folder, peer, result);
        });
    }

    fn start_relay_using(self: &Arc<Self>, candidate: &Contact<'_>) {
        let Some(peer) = candidate.peer else { return };
        let folder = candidate.folder;
        let (active, _, direct) = self.contact_status(folder, Some(peer));
        if active
            || !self.relay_enabled
            || !folder.preferences().relay
            || !candidate
                .tracker_seen
                .is_some_and(|seen| seen.elapsed() >= self.relay_fallback_delay)
            || direct.is_some_and(|last| {
                last.elapsed()
                    < self.relay_fallback_delay.max(3 * self.sync_interval).max(
                        Duration::from_secs(crate::peer::DIRECT_ROUTE_RECENT_SECONDS),
                    )
            })
        {
            return;
        }
        let key = (candidate.id.to_owned(), peer);
        let revision = self.contact_revision(folder);
        let now = Instant::now();
        let mut contacts = self.contacts.lock().unwrap();
        // A relay-only configuration needs no direct trial. Otherwise wait
        // until an actual direct failure, without requiring another dial
        // merely to reconsider a previously deferred relay.
        if self.direct_enabled(folder, candidate.utp_only)
            && !contacts
                .started
                .get(&candidate.key())
                .is_some_and(|attempt| attempt.failures > 0)
        {
            return;
        }
        if !contacts.has_capacity(candidate.id, self.max_parallel_peers)
            || !contacts.begin_relay(&key, now, revision)
        {
            drop(contacts);
            self.diagnostics.count_relay(false);
            return;
        }
        drop(contacts);
        let folder = Arc::clone(folder);
        let node = Arc::clone(self);
        node.diagnostics.count_outbound_worker();
        thread::spawn(move || {
            // A direct route may have authenticated since the scheduler
            // snapshot. Release the relay lease without changing its outcome.
            if node.contact_status(&folder, Some(peer)).0 {
                node.contacts.lock().unwrap().active_relays.remove(&key);
                node.diagnostics.count_relay(false);
                return;
            }
            node.diagnostics.count_relay(true);
            let result = node.connect_relay(&folder, peer);
            let unchanged = node.contact_revision(&folder) == revision;
            node.contacts.lock().unwrap().finish_relay(
                &key,
                Instant::now(),
                revision,
                unchanged,
                &result,
            );
            node.report_contact_result(&key.0, &folder, Some(peer), result.map(|_| ()));
        });
    }

    fn report_contact_result(
        &self,
        share: &str,
        folder: &Folder,
        peer: Option<PeerId>,
        result: Result<()>,
    ) {
        if let Err(error) = &result {
            if error.is::<PeerSessionFailure>() {
                self.log(result);
                return;
            }
            let local = self
                .registered
                .lock()
                .unwrap()
                .persisted
                .folders
                .get(share)
                .filter(|entry| entry.user_share() && !entry.disconnected)
                .and_then(|entry| entry.local_id.clone());
            if let Some(id) = local {
                let suppressed = error.is::<crate::wire::PeerTransientIo>()
                    && alternate_healthy_peer(
                        &self.peer_history.lock().unwrap(),
                        &folder.key.share,
                        peer,
                        &[],
                        Instant::now(),
                    );
                if !suppressed {
                    self.diagnostics.observe_folder_error(id, Some(error));
                }
            }
        }
        self.log(result);
    }

    fn fresh_direct_observation(&self, share: &str, address: SocketAddr, utp_only: bool) {
        let key = (share.to_owned(), KnownHost::from(address).id(), utp_only);
        self.contacts.lock().unwrap().forget_failed_route(&key);
        self.wake_sync();
    }

    fn contact_revision(&self, folder: &Folder) -> ContactRevision {
        let (index, hint) = folder.sync_revision();
        (
            index,
            hint,
            self.network_reloads.load(Ordering::Acquire),
            self.rates.download.enabled(),
            self.rates.upload.enabled(),
        )
    }

    fn contact_status(
        &self,
        folder: &Folder,
        peer: Option<PeerId>,
    ) -> (bool, bool, Option<Instant>) {
        peer_contact_status(&self.peer_history.lock().unwrap(), &folder.key.share, peer)
    }

    fn connect_direct(
        &self,
        host: KnownHost,
        folder: Arc<Folder>,
        expected: Option<PeerId>,
        utp_only: bool,
        standard_lan: bool,
        dht_only: bool,
    ) -> (DirectOutcome, Result<()>) {
        let direct_active = || {
            let (active, relaying, _) = self.contact_status(&folder, expected);
            active && !relaying
        };
        let mut self_dial = None;
        let mut attempted = false;
        let failed_or_skipped = |attempted| {
            (
                if attempted {
                    DirectOutcome::Failed
                } else {
                    DirectOutcome::Skipped
                },
                Ok(()),
            )
        };
        if self.tcp_enabled && !utp_only {
            if let Ok(addresses) = host.addresses() {
                for address in addresses {
                    // A Tracker observation can arrive after tick() took its
                    // discovery snapshot but before this worker starts dialing.
                    if dht_only && self.is_self_endpoint(address, Instant::now()) {
                        continue;
                    }
                    if direct_active() {
                        return failed_or_skipped(attempted);
                    }
                    attempted = true;
                    if let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_secs(2))
                    {
                        match self.connect_tunnel(stream.into(), &folder, expected, standard_lan) {
                            Ok(tunnel) => {
                                let result = self.sync_session(tunnel, folder, false);
                                let outcome =
                                    result.as_ref().map_or(DirectOutcome::Failed, |idle| {
                                        DirectOutcome::Reconciled { idle: *idle }
                                    });
                                return (outcome, result.map(|_| ()));
                            }
                            Err(error) if error.is::<crate::wire::LocalPeerError>() => {
                                self.record_self_endpoint(address);
                                self_dial = Some(address);
                            }
                            Err(error) => self.log(Err(error)),
                        }
                    }
                }
            } else {
                attempted = true;
            }
        }
        if let Some(endpoint) = self
            .utp
            .as_ref()
            .filter(|_| self.utp_tunnels && folder.key.advanced.is_none())
        {
            if let Ok(addresses) = host.addresses() {
                for address in addresses {
                    if self_dial == Some(address) {
                        continue;
                    }
                    // Revalidate again before uTP fallback, not just TCP.
                    if dht_only && self.is_self_endpoint(address, Instant::now()) {
                        continue;
                    }
                    if direct_active() {
                        return failed_or_skipped(attempted);
                    }
                    attempted = true;
                    if let Ok(stream) = endpoint.connect(address) {
                        match self.connect_tunnel(
                            Stream::Utp(stream, address),
                            &folder,
                            expected,
                            false,
                        ) {
                            Ok(tunnel) => {
                                let result = self.sync_session(tunnel, folder, false);
                                let outcome =
                                    result.as_ref().map_or(DirectOutcome::Failed, |idle| {
                                        DirectOutcome::Reconciled { idle: *idle }
                                    });
                                return (outcome, result.map(|_| ()));
                            }
                            Err(error) if error.is::<crate::wire::LocalPeerError>() => {
                                self.record_self_endpoint(address);
                            }
                            Err(error) => self.log(Err(error)),
                        }
                    }
                }
            } else {
                attempted = true;
            }
        }
        let (active, _, _) = self.contact_status(&folder, expected);
        if attempted && expected.is_none() && !active {
            let id = hex::encode(&folder.key.share);
            let local = self
                .registered
                .lock()
                .unwrap()
                .persisted
                .folders
                .get(&id)
                .filter(|entry| {
                    entry.user_share()
                        && !entry.disconnected
                        && !entry.prefs.paused
                        && entry.hosts.iter().any(|saved| saved.id() == host.id())
                })
                .and_then(|entry| entry.local_id.clone());
            if let Some(id) = local {
                let addresses: Vec<_> = host.addresses().map(Iterator::collect).unwrap_or_default();
                let redundant = !addresses.is_empty()
                    && alternate_healthy_peer(
                        &self.peer_history.lock().unwrap(),
                        &folder.key.share,
                        None,
                        &addresses,
                        Instant::now(),
                    );
                let error = anyhow::anyhow!("Could not connect to known peer {}", host.id());
                if redundant {
                    self.log(Err(error));
                } else {
                    self.diagnostics.observe_folder_error(id, Some(&error));
                }
            }
        }
        failed_or_skipped(attempted)
    }

    fn connect_relay(&self, folder: &Arc<Folder>, remote: PeerId) -> Result<Option<bool>> {
        let clients = self.relay_clients.lock().unwrap().clone();
        for client in clients {
            if let Ok(stream) = client.connect(remote) {
                let tunnel = self.connect_tunnel(stream, folder, Some(remote), false)?;
                return self
                    .sync_session(tunnel, Arc::clone(folder), false)
                    .map(Some);
            }
        }
        Ok(None)
    }

    fn connect_tunnel(
        &self,
        stream: Stream,
        folder: &Folder,
        expected: Option<PeerId>,
        standard_lan: bool,
    ) -> Result<Tunnel> {
        let mut tunnel = if folder.key.advanced.is_some() {
            let Stream::Tcp(socket) = stream else {
                bail!("advanced shares require direct TCP")
            };
            self.connect_advanced(socket, folder)?
        } else if standard_lan
            && matches!(folder.key.kind, b'A' | b'B')
            && expected.is_some_and(|id| id[0] >> 4 >= 2)
        {
            let Stream::Tcp(socket) = stream else {
                bail!("standard TLS-PSK requires direct TCP")
            };
            Tunnel::connect_standard_tls(
                socket,
                self.peer,
                &folder.key.share,
                &folder.key.password,
            )?
        } else {
            Tunnel::connect(stream, self.peer, &folder.key.share, folder.credential())?
        };
        self.configure_tunnel(&mut tunnel);
        ensure!(
            expected.is_none_or(|id| id == tunnel.remote),
            "peer ID differs from the discovery announcement"
        );
        Ok(tunnel)
    }

    fn configure_tunnel(&self, tunnel: &mut Tunnel) {
        if self.compression.enabled {
            tunnel.compression(
                self.compression.threshold,
                Duration::from_micros(self.compression.delay_micros),
            );
        }
    }

    fn sync_session(&self, tunnel: Tunnel, folder: Arc<Folder>, incoming: bool) -> Result<bool> {
        let exit = self.verbose.then(|| SessionExit::new(&tunnel, incoming));
        let id = (tunnel.share.clone(), tunnel.remote);
        let direct = tunnel.transport() != "relay";
        {
            let mut peers = self.peer_history.lock().unwrap();
            if peers.len() >= 4096 {
                let cutoff = crate::folder::now() - 300;
                peers.retain(|_, status| status.sessions > 0 || status.last_seen >= cutoff);
            }
            if peers.len() < 4096 || peers.contains_key(&id) {
                let status = peers.entry(id.clone()).or_insert(PeerStatus {
                    name: None,
                    sessions: 0,
                    direct_sessions: 0,
                    last_seen: 0,
                    transport: tunnel.transport(),
                    address: tunnel.address(),
                    last_direct: None,
                    last_reconciled: None,
                });
                status.sessions += 1;
                status.direct_sessions += usize::from(direct);
                status.last_seen = crate::folder::now();
                status.transport = tunnel.transport();
                status.address = tunnel.address();
                if status.transport != "relay" {
                    status.last_direct = Some(Instant::now());
                }
            }
        }
        let device = self
            .registered
            .lock()
            .unwrap()
            .persisted
            .settings
            .as_ref()
            .expect("settings initialized")
            .name
            .clone();
        let local_id = self
            .registered
            .lock()
            .unwrap()
            .persisted
            .folders
            .get(&hex::encode(&folder.key.share))
            .filter(|entry| entry.user_share())
            .and_then(|entry| entry.local_id.clone());
        let inspect_files = local_id.is_some() && folder.key.kind != b'F';
        let mut session = Session::new(
            tunnel,
            Arc::clone(&folder),
            Arc::clone(&self.paused),
            Arc::clone(&self.rates),
        );
        session.policy(device, self.sync_max_time_diff);
        session.idle_backoff(local_id.is_some());
        session.verbose(self.verbose);
        let history = Arc::clone(&self.peer_history);
        let peer_key = id.clone();
        session.on_peer_name(Box::new(move |name| {
            if let Some(status) = history.lock().unwrap().get_mut(&peer_key) {
                if status.name.as_deref() != Some(name) {
                    status.name = Some(name.to_owned());
                }
            }
        }));
        let history = Arc::clone(&self.peer_history);
        let peer_key = id.clone();
        session.on_reconciled(Box::new(move || {
            if let Some(status) = history.lock().unwrap().get_mut(&peer_key) {
                status.last_reconciled = Some(Instant::now());
            }
        }));
        if inspect_files {
            let diagnostics = Arc::clone(&self.diagnostics);
            let fid = local_id.clone().expect("a user share has a local ID");
            session.diagnostics(Box::new(move |message| {
                diagnostics.record("file", message, Some(fid.clone()));
            }));
        }
        let result = session.run(incoming);
        let compressed_tx_bytes = session.compressed_tx_bytes();
        drop(session);
        self.diagnostics
            .count_completed(compressed_tx_bytes, incoming);
        if let Some(local_id) = local_id {
            // Suppress only a transient transport error from one authenticated
            // peer while another has recently reconciled this same share,
            // including verified peers between idle polls. Keep its retry
            // and verbose diagnostics; do not clear an existing folder error
            // just because this failure is routine.
            let suppress = result.as_ref().err().is_some_and(|error| {
                redundant_peer_error(&self.peer_history.lock().unwrap(), &id, error)
            });
            if let Some(message) = folder.install_error_message() {
                self.diagnostics
                    .observe_folder_error(local_id, Some(&anyhow::anyhow!(message)));
            } else if !suppress {
                // A successful metadata reconciliation does not imply that
                // a destination name conflict has been resolved.
                let conflict = result
                    .is_ok()
                    .then(|| folder.name_conflict_message())
                    .flatten()
                    .map(anyhow::Error::msg);
                self.diagnostics
                    .observe_folder_error(local_id, result.as_ref().err().or(conflict.as_ref()));
            }
        }
        if let Some(status) = self.peer_history.lock().unwrap().get_mut(&id) {
            status.sessions = status.sessions.saturating_sub(1);
            status.direct_sessions = status.direct_sessions.saturating_sub(usize::from(direct));
            status.last_seen = crate::folder::now();
            if direct
                && (result.is_ok()
                    || result
                        .as_ref()
                        .err()
                        .and_then(|error| error.downcast_ref::<io::Error>())
                        .is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof))
            {
                status.last_direct = Some(Instant::now());
            }
        }
        if let Some(exit) = exit {
            eprintln!("{}", exit.summary(&result));
        }
        result.map_err(|error| {
            let context = PeerSessionFailure(error.to_string());
            error.context(context)
        })
    }

    fn peer_statuses(&self, share: &[u8], unavailable: bool) -> Vec<Value> {
        self.peer_history.lock().unwrap().iter().filter(|((id, peer), _)| id == share && peer != &self.peer).map(|((_, peer), data)| {
            let online = data.sessions > 0 || (crate::folder::now() - data.last_seen) < crate::peer::PEER_RECENT_SECONDS;
            json!({"id": hex::encode(peer), "name": data.name, "online": online && !unavailable && !self.paused.load(Ordering::Acquire),
                "transport": data.transport, "address": data.address.map(|addr| addr.to_string()), "lastseen": data.last_seen})
        }).collect()
    }

    fn log(&self, result: Result<()>) {
        if self.verbose {
            if let Err(error) = result {
                // Authenticated synchronization sessions already report their
                // full exit summary, including UnexpectedEof. Other transport
                // failures (before authentication) still need a diagnostic.
                if !error.is::<PeerSessionFailure>() {
                    eprintln!("Peer session ended: {}", verbose_peer_error(&error));
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct AddFolder {
    path: PathBuf,
    secret: Option<String>,
    link: Option<String>,
    #[serde(alias = "hosts")]
    known_hosts: Option<Value>,
    version: Option<u8>,
    encrypted: Option<bool>,
    master: Option<bool>,
    name: Option<String>,
    #[serde(rename = "selectivesync", alias = "selective_sync")]
    selective: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_force")]
    force: bool,
    #[serde(flatten)]
    prefs: Value,
}

fn deserialize_force<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    match Value::deserialize(deserializer)? {
        Value::Bool(value) => Ok(value),
        Value::String(value) if matches!(value.as_str(), "true" | "1") => Ok(true),
        Value::String(value) if matches!(value.as_str(), "false" | "0") => Ok(false),
        Value::Number(value) if value.as_f64() == Some(1.0) => Ok(true),
        Value::Number(value) if value.as_f64() == Some(0.0) => Ok(false),
        _ => Err(serde::de::Error::custom("Expected a boolean")),
    }
}

fn key_view(key: &ShareKey) -> Value {
    let mut data = json!({"secret": key.text, "rosecret": key.read_key(), "type": char::from(key.kind).to_string()});
    if let Some(cipher) = key.cipher_key() {
        data["encryptsecret"] = json!(cipher);
    }
    data
}

fn folder_view(
    node: &Node,
    key: &ShareKey,
    registration: &Registration,
    mounted: Option<&Arc<Folder>>,
    expose_secret: bool,
) -> Value {
    let id = hex::encode(&key.share);
    let mut view = if expose_secret {
        key_view(key)
    } else {
        json!({})
    };
    view["id"] = json!(registration.local_id.as_deref().unwrap_or(&id));
    view["folderid"] = view["id"].clone();
    view["name"] = json!(registration.name);
    view["path"] = if registration.disconnected {
        Value::Null
    } else {
        json!(registration.path)
    };
    view["secrettype"] = if key.advanced.is_some() {
        json!("advanced")
    } else {
        json!(char::from(key.kind).to_string())
    };
    view["encrypted"] = json!(key.encrypted());
    view["has_key"] = json!(true);
    view["paused"] = json!(registration.prefs.paused);
    view["selectivesync"] = json!(registration.prefs.selective);
    let paused = registration.prefs.paused || node.paused.load(Ordering::Acquire);
    let now = crate::folder::now();
    let online = if registration.disconnected || paused {
        0
    } else {
        node.peer_history
            .lock()
            .unwrap()
            .range((key.share.clone(), [0; 20])..=(key.share.clone(), [u8::MAX; 20]))
            .filter(|(_, status)| {
                status.sessions > 0 || now - status.last_seen < crate::peer::PEER_RECENT_SECONDS
            })
            .count()
    };
    view["onlinepeerscount"] = json!(online);
    view["lastsync"] = json!(mounted.map_or(0, |folder| folder.last_sync.load(Ordering::Relaxed)));
    view["error"] = mounted
        .and_then(|folder| folder.install_error_message())
        .map_or_else(
            || {
                node.diagnostics
                    .folder_error(registration.local_id.as_deref().unwrap_or(&id))
            },
            |message| json!(message),
        );
    view["iswritable"] = json!(key.can_write());
    view["synclevel"] = json!(if registration.disconnected {
        0
    } else if registration.prefs.selective {
        1
    } else {
        2
    });
    view
}

pub(super) fn container_unauthenticated_management() -> bool {
    // Official images set this so Docker-published loopback management can
    // stay passwordless, matching the macOS app default.
    std::env::var("RUSTLE_SYNC_CONTAINER").as_deref() == Ok("1")
}

fn loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host == "[::1]" {
        return true;
    }
    if let Ok(address) = host.parse::<SocketAddr>() {
        return address.ip().is_loopback();
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    host.rsplit_once(':').is_some_and(|(name, port)| {
        name.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok()
    })
}

fn reply(request: Request, status: u16, value: Value) {
    let body = if status == 200 {
        json!({"status": status, "data": value})
    } else {
        json!({"status": status, "error": value})
    };
    let response = Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").expect("valid header"))
        .with_header(Header::from_bytes("Cache-Control", "no-store").expect("valid header"))
        .with_header(Header::from_bytes("Referrer-Policy", "no-referrer").expect("valid header"));
    let _ = request.respond(response);
}

#[derive(Debug)]
struct NotFound;

#[derive(Debug)]
struct Forbidden;
#[derive(Debug)]
struct RequestError(u16, &'static str);

#[derive(Debug)]
struct NonemptyDirectory(u16);
impl std::fmt::Display for NonemptyDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The shared directory is not empty")
    }
}
impl std::error::Error for NonemptyDirectory {}
impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for RequestError {}
impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("operation requires a writable share")
    }
}
impl std::error::Error for Forbidden {}
impl std::fmt::Display for NotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unknown API resource")
    }
}
impl std::error::Error for NotFound {}

const MANAGEMENT_WORKERS: usize = 16;
const MANAGEMENT_CONNECTION_LIMITS: ConnectionLimits = ConnectionLimits {
    read: Duration::from_secs(5),
    write: Duration::from_secs(5),
    handshake: Duration::from_secs(5),
    connections: 64,
};

fn claim_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut count = counter.load(Ordering::Acquire);
    while count < limit {
        match counter.compare_exchange_weak(count, count + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => count = actual,
        }
    }
    false
}

struct ManagementSlot(Arc<AtomicUsize>);

impl ManagementSlot {
    fn claim(in_flight: &Arc<AtomicUsize>) -> Option<Self> {
        claim_slot(in_flight, MANAGEMENT_WORKERS).then(|| Self(Arc::clone(in_flight)))
    }
}

impl Drop for ManagementSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle(request: Request, node: &Node, auth: &Management) {
    let Some(mut request) = auth.special(request, node) else {
        return;
    };
    if !auth.authorized(&request) {
        web::unauthorized(request, auth.has_basic());
        return;
    }
    let mut body = Vec::new();
    if request.body_length().unwrap_or_default() > 65536
        || request
            .as_reader()
            .take(65537)
            .read_to_end(&mut body)
            .is_err()
        || body.len() > 65536
    {
        reply(request, 400, json!("invalid request body"));
        return;
    }
    if !body.is_empty()
        && !auth.configured()
        && !request.headers().iter().any(|header| {
            header.field.equiv("Content-Type")
                && header
                    .value
                    .as_str()
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        reply(request, 415, json!("expected application/json"));
        return;
    }
    let parsed = if body.is_empty() {
        Ok(json!({}))
    } else {
        serde_json::from_slice::<Value>(&body)
    };
    let result = parsed.map_err(anyhow::Error::from).and_then(|body| {
        let (url, query) = request.url().split_once('?').unwrap_or((request.url(), ""));
        let route = url.strip_prefix("/api/v2/").ok_or(NotFound)?;
        route_request(
            node,
            request.method(),
            &route.split('/').collect::<Vec<_>>(),
            body,
            query,
        )
    });
    match result {
        Ok(value) => reply(request, 200, value),
        Err(error) if error.is::<NotFound>() => reply(request, 404, json!(error.to_string())),
        Err(error) if error.is::<Forbidden>() => reply(request, 403, json!(error.to_string())),
        Err(error) if error.is::<rusqlite::Error>() => {
            reply(request, 500, json!("Storage operation failed"))
        }
        Err(error) => {
            let status = error
                .downcast_ref::<RequestError>()
                .map_or(400, |error| error.0);
            reply(request, status, json!(error.to_string()))
        }
    }
}

fn route_request(
    node: &Node,
    method: &Method,
    route: &[&str],
    body: Value,
    query: &str,
) -> Result<Value> {
    if matches!(
        route,
        ["events" | "alerts" | "notifications" | "debug", ..]
            | ["client", "history" | "session" | "preferences", ..]
    ) {
        return node
            .diagnostics
            .route(node, method, route, &body, &web::parameters(query)?);
    }
    let result = route_request_internal(node, method, route, body, query)?;
    let (folder, message) = match (method, route) {
        (Method::Post, ["folders"]) => (result["id"].as_str(), "Folder added"),
        (Method::Delete, ["folders", id]) => {
            node.diagnostics.clear_folder(id);
            (
                Some(*id),
                if result["removed"] == true {
                    "Folder removed"
                } else {
                    "Folder disconnected"
                },
            )
        }
        (Method::Patch | Method::Put, ["folders", id]) => (Some(*id), "Folder updated"),
        (Method::Post, ["folders", id, "rescan"]) => (Some(*id), "Folder rescan requested"),
        (Method::Patch | Method::Put, ["client"] | ["client", "settings" | "schedule"]) => {
            (None, "Client settings updated")
        }
        (Method::Post, ["advanced"]) => (result["id"].as_str(), "Advanced share created or joined"),
        _ => return Ok(result),
    };
    node.diagnostics.record(
        if folder.is_some() {
            "folder"
        } else {
            "management"
        },
        message,
        folder.map(str::to_owned),
    );
    Ok(result)
}

fn route_request_internal(
    node: &Node,
    method: &Method,
    route: &[&str],
    body: Value,
    query: &str,
) -> Result<Value> {
    match (method, route) {
        (Method::Post, ["client", "shutdown"]) => {
            node.stopping.store(true, Ordering::Release);
            Ok(json!({}))
        }
        (Method::Post, ["client", "suggestedfolderpath"]) => {
            let state = node.registered.lock().unwrap();
            let dir = &state
                .persisted
                .settings
                .as_ref()
                .expect("settings initialized")
                .directory;
            let name = body["foldername"]
                .as_str()
                .and_then(master::local_folder_label)
                .ok_or(RequestError(400, "Invalid folder name"))?;
            let existing = body
                .get("existing")
                .map(|value| value.as_bool().context("existing must be a boolean"))
                .transpose()?
                .unwrap_or(false);
            let target = if existing {
                master::existing_folder_path(node, &state.persisted.folders, dir, name)?.ok_or(
                    RequestError(
                        400,
                        "No existing directory is available beneath the default folder path",
                    ),
                )?
            } else {
                master::available_folder_path(node, &state.persisted.folders, dir, name, false)?
                    .ok_or(RequestError(
                        400,
                        "No safe directory is available beneath the default folder path",
                    ))?
            };
            Ok(json!({"path": web::display_server_path(&target)?}))
        }
        (Method::Get | Method::Patch | Method::Put, ["client"]) => {
            if method != &Method::Get {
                if let Some(paused) = body.get("paused") {
                    let paused = paused.as_bool().context("paused must be a boolean")?;
                    let mut registered = node.registered.lock().unwrap();
                    let mut next = registered.persisted.clone();
                    next.paused = paused;
                    node.persist(&next)?;
                    registered.persisted = next;
                    node.apply_policy(&registered.persisted);
                    for folder in registered.folders.values() {
                        folder.notify_sync();
                    }
                    node.wake_sync();
                }
            }
            Ok(
                json!({"version": env!("CARGO_PKG_VERSION"), "peerid": hex::encode(node.peer),
                "paused": node.paused.load(Ordering::Acquire),
                "link_url": node.link_url.as_ref().map(|url| url.as_str()),
                "link_domain": node.link_url.as_ref().map(|url| url.origin().ascii_serialization())}),
            )
        }
        (Method::Get | Method::Patch | Method::Put, ["client", "settings"]) => {
            let mut registered = node.registered.lock().unwrap();
            if method == &Method::Get {
                return Ok(registered
                    .persisted
                    .settings
                    .as_ref()
                    .expect("settings initialized")
                    .view(node));
            }
            let mut next = registered.persisted.clone();
            let settings = next.settings.as_mut().expect("settings initialized");
            settings.update(node, &body)?;
            let result = settings.view(node);
            node.persist(&next)?;
            registered.persisted = next;
            node.apply_policy(&registered.persisted);
            node.wake_sync();
            Ok(result)
        }
        (Method::Get | Method::Patch | Method::Put, ["client", "schedule"]) => {
            let mut registered = node.registered.lock().unwrap();
            if method != &Method::Get {
                let mut next = registered.persisted.clone();
                let schedule: settings::Schedule = serde_json::from_value(body)?;
                schedule.validate()?;
                next.settings
                    .as_mut()
                    .expect("settings initialized")
                    .schedule = schedule;
                node.persist(&next)?;
                registered.persisted = next;
                node.apply_policy(&registered.persisted);
                node.wake_sync();
            }
            Ok(serde_json::to_value(
                &registered
                    .persisted
                    .settings
                    .as_ref()
                    .expect("settings initialized")
                    .schedule,
            )?)
        }
        (Method::Get, ["folders"] | ["folders", "activity"]) => {
            let state = node.registered.lock().unwrap();
            let mut active = Vec::new();
            let mut disconnected = Vec::new();
            for registration in state
                .persisted
                .folders
                .values()
                .filter(|entry| entry.user_share())
            {
                let key = ShareKey::parse(&registration.secret)?;
                let id = hex::encode(&key.share);
                let view = folder_view(node, &key, registration, state.folders.get(&id), false);
                if registration.disconnected {
                    disconnected.push(view);
                } else {
                    active.push(view);
                }
            }
            node.advanced
                .lock()
                .unwrap()
                .append_views(node, &mut active, &mut disconnected);
            if route.len() == 2 {
                active.extend(disconnected);
                Ok(json!({"activity": active}))
            } else {
                Ok(json!({"folders": active, "disconnectedfolders": disconnected}))
            }
        }
        (Method::Post, ["folders"]) => {
            let input = serde_json::from_value(body)?;
            let folder = node.add(&input)?;
            let state = node.registered.lock().unwrap();
            let registration = &state.persisted.folders[&hex::encode(&folder.key.share)];
            Ok(folder_view(
                node,
                &folder.key,
                registration,
                Some(&folder),
                true,
            ))
        }
        (Method::Post, ["secret"]) => {
            #[derive(Deserialize)]
            struct Settings {
                version: Option<u8>,
                encrypted: Option<bool>,
                master: Option<bool>,
            }
            let settings: Settings = serde_json::from_value(body)?;
            if settings.master == Some(true) {
                ensure!(
                    matches!(settings.version, None | Some(3)),
                    "master shares require version 3"
                );
                return Ok(key_view(&ShareKey::generate_master()?));
            }
            Ok(key_view(&ShareKey::generate(
                settings.version,
                settings.encrypted,
            )?))
        }
        (_, ["folders", id, tail @ ..]) => folder_request(node, method, id, tail, body, query),
        (_, ["jobs", route @ ..]) => node.jobs(method, route, body),
        (_, ["master", route @ ..]) => node.master(method, route, body),
        (_, ["advanced", route @ ..]) => node.advanced_route(method, route, body),
        _ => Err(NotFound.into()),
    }
}

// Stop index writers before the registry and local fingerprints change together.
// A failed open or transaction must leave the original mount available.
fn transition_mount(
    node: &Node,
    old: Option<&Arc<Folder>>,
    next: &Registration,
    key: ShareKey,
    persist: impl FnOnce() -> Result<()>,
) -> Result<Option<Arc<Folder>>> {
    let remount = !next.disconnected && old.is_none_or(|folder| folder.root != next.path);
    let displaced = old.filter(|_| remount || next.disconnected);
    if let Some(folder) = displaced {
        folder.deactivate();
    }
    let prepared = (|| -> Result<_> {
        let replacement = if remount {
            let folder = open_registration(
                &node.storage,
                next,
                key,
                node.peer,
                node.extended_attributes,
                next.prefs.clone(),
                node.posix_fs_acl_mode,
            )?;
            folder.reset_local_observations();
            Some(Arc::new(folder))
        } else if next.disconnected {
            None
        } else {
            old.cloned()
        };
        persist()?;
        Ok(replacement)
    })();
    if prepared.is_err() {
        if let Some(folder) = displaced {
            folder.active.store(true, Ordering::Release);
        }
    }
    let current = prepared?;
    if let Some(folder) = &current {
        folder.set_preferences(next.prefs.clone());
    }
    Ok(current)
}

fn patch_registration(
    node: &Node,
    folder: &mut Registration,
    key: &ShareKey,
    body: &Value,
    overlaps: impl FnOnce(&Path) -> bool,
) -> Result<()> {
    let mut prefs = folder.prefs.update(body)?;
    prefs.ignore_symlinks = node.ignore_symlinks;
    let mode = body
        .get("synclevel")
        .map(|level| {
            level
                .as_u64()
                .filter(|mode| *mode <= 2)
                .context("invalid sync level")
        })
        .transpose()?;
    if let Some(mode @ (1 | 2)) = mode {
        prefs.selective = mode == 1;
    }
    ensure!(
        !prefs.selective || key.kind != b'F',
        "selective sync is unavailable for F shares"
    );
    if let Some(name) = body.get("name") {
        folder.name = name
            .as_str()
            .context("folder name must be a string")?
            .to_owned();
    }
    let path = body.get("path");
    if mode == Some(0) || path.is_some_and(Value::is_null) {
        folder.disconnected = true;
    } else if let Some(path) = path {
        let root =
            Path::new(path.as_str().context("folder path must be a string")?).canonicalize()?;
        ensure!(
            root.is_dir()
                && root.starts_with(&node.directory)
                && !root.starts_with(&node.storage)
                && !node.storage.starts_with(&root),
            "folder is outside the configured root"
        );
        ensure!(!overlaps(&root), "folder overlaps an existing share");
        folder.path = root;
        folder.disconnected = false;
    }
    folder.prefs = prefs;
    Ok(())
}

fn known_hosts_request(
    method: &Method,
    tail: &[&str],
    body: Value,
    hosts: &mut Vec<KnownHost>,
) -> Result<Value> {
    match (method, tail) {
        (Method::Get, ["knownhosts"]) => (),
        (Method::Patch | Method::Put, ["knownhosts"]) => {
            *hosts = master::known_hosts(body.get("hosts").context("missing known hosts")?)?;
            ensure!(hosts.len() <= MAX_HOSTS, "too many known peers");
        }
        (Method::Post, ["knownhosts"]) => {
            let host: KnownHost = serde_json::from_value(body)?;
            ensure!(
                host.port > 0
                    && !host.host.is_empty()
                    && host.host.len() <= 253
                    && (host.host.parse::<IpAddr>().is_ok()
                        || host
                            .host
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))),
                "invalid known peer address"
            );
            if hosts.iter().all(|existing| existing.id() != host.id()) {
                ensure!(hosts.len() < MAX_HOSTS, "too many known peers");
                hosts.push(host.clone());
            }
            return Ok(host.view());
        }
        (Method::Delete, ["knownhosts", tail @ ..]) if tail.len() <= 1 => {
            let before = hosts.len();
            hosts.retain(|host| {
                tail.first()
                    .is_some_and(|requested| host.id() != *requested)
            });
            if !tail.is_empty() && before == hosts.len() {
                return Err(NotFound.into());
            }
        }
        _ => return Err(NotFound.into()),
    }
    Ok(json!({"knownhosts": hosts.iter().map(KnownHost::view).collect::<Vec<_>>()}))
}

fn folder_peer_response(
    node: &Node,
    key: &ShareKey,
    registration: &Registration,
    peer: &[&str],
) -> Result<Value> {
    let unavailable = registration.disconnected || registration.prefs.paused;
    let mut statuses = node.peer_statuses(&key.share, unavailable);
    if !unavailable && !node.paused.load(Ordering::Acquire) {
        node.extend_candidate_roster(&hex::encode(&key.share), &registration.prefs, &mut statuses);
    }
    match peer {
        [] => Ok(json!({"peers": statuses})),
        [id] => statuses
            .into_iter()
            .find(|status| status["id"] == *id)
            .ok_or_else(|| NotFound.into()),
        _ => Err(NotFound.into()),
    }
}

fn folder_request(
    node: &Node,
    method: &Method,
    id: &str,
    tail: &[&str],
    body: Value,
    query: &str,
) -> Result<Value> {
    let mut registered = node.registered.lock().unwrap();
    let network_id = registered
        .persisted
        .folders
        .iter()
        .find_map(|(network, entry)| {
            (entry.local_id.as_deref() == Some(id)).then(|| network.clone())
        });
    if network_id.is_none() && !registered.persisted.folders.contains_key(id) {
        return node.advanced.lock().unwrap().folder_request(
            node,
            &registered,
            method,
            id,
            tail,
            body,
        );
    }
    let id = network_id.as_deref().unwrap_or(id);
    let details = registered
        .persisted
        .folders
        .get(id)
        .filter(|entry| entry.user_share())
        .ok_or(NotFound)?;
    let key = ShareKey::parse(&details.secret)?;
    if matches!((method, tail), (Method::Get, [])) {
        return Ok(folder_view(
            node,
            &key,
            details,
            registered.folders.get(id),
            true,
        ));
    }
    if matches!((method, tail), (Method::Get, ["activity"])) {
        return Ok(folder_view(
            node,
            &key,
            details,
            registered.folders.get(id),
            false,
        ));
    }
    if matches!((method, tail), (Method::Get, ["prefs"])) {
        return Ok(serde_json::to_value(&details.prefs)?);
    }
    if tail.first() == Some(&"knownhosts") {
        let mut next = registered.persisted.clone();
        let hosts = &mut next.folders.get_mut(id).expect("registered folder").hosts;
        let result = known_hosts_request(method, tail, body, hosts)?;
        if method != &Method::Get {
            node.persist(&next)?;
            registered.persisted = next;
            if let Some(folder) = registered.folders.get(id) {
                folder.notify_sync();
            }
            node.wake_sync();
        }
        return Ok(result);
    }
    if matches!(
        (method, tail),
        (Method::Patch | Method::Put, [] | ["prefs"])
    ) {
        let mut next = registered.persisted.clone();
        let folder = next.folders.get_mut(id).expect("registered folder");
        patch_registration(node, folder, &key, &body, |root| {
            registered.folders.iter().any(|(other, folder)| {
                other != id && (root.starts_with(&folder.root) || folder.root.starts_with(root))
            }) || node.advanced.lock().unwrap().overlaps(root)
        })?;
        let response = if tail.is_empty() {
            folder_view(
                node,
                &key,
                folder,
                registered
                    .folders
                    .get(id)
                    .filter(|_| !folder.disconnected && details.path == folder.path),
                true,
            )
        } else {
            serde_json::to_value(&folder.prefs)?
        };
        let old = registered.folders.get(id);
        let replacement = &next.folders[id];
        // Persist selection before publishing the selective preference: existing
        // regular files keep their selected status across a daemon restart.
        if let Some(old) = old.filter(|old| {
            !details.prefs.selective
                && replacement.prefs.selective
                && !replacement.disconnected
                && old.root == replacement.path
                && body["clear"] != true
        }) {
            old.seed_selection_from_observations(&replacement.prefs)?;
        }
        let current = transition_mount(node, old, replacement, key, || node.persist(&next))?;
        let displaced = old
            .filter(|old| current.as_ref().is_none_or(|new| !Arc::ptr_eq(old, new)))
            .cloned();
        registered.persisted = next;
        if let Some(folder) = &current {
            registered.folders.insert(id.to_owned(), folder.clone());
        } else {
            registered.folders.remove(id);
        }
        drop(registered);
        if let Some(folder) = displaced {
            folder.refresh_markers(true)?;
        }
        if let Some(folder) = current {
            if body["clear"] == true && folder.preferences().selective {
                for file in file_views(&folder)? {
                    if let Some(id) = file["id"].as_str() {
                        folder.select(id, false, false)?;
                    }
                }
            }
            folder.refresh_markers(false)?;
        }
        node.wake_sync();
        return Ok(response);
    }
    if let (Method::Get, ["peers", peer @ ..]) = (method, tail) {
        return folder_peer_response(node, &key, details, peer);
    }
    if matches!((method, tail), (Method::Delete, [])) {
        let flag = |name: &str| {
            body[name] == true
                || url::form_urlencoded::parse(query.as_bytes()).any(|(key, value)| {
                    key == name && matches!(value.as_ref(), "true" | "1" | "yes")
                })
        };
        if flag("deletedirectory") {
            return Err(RequestError(501, "Deleting the local directory is unavailable").into());
        }
        if flag("fromalldevices") {
            return node.remove_linked_folder(&mut registered, id);
        }
    }
    let folder = Arc::clone(registered.folders.get(id).ok_or(NotFound)?);
    match (method, tail) {
        (Method::Delete, []) => {
            let mut next = registered.persisted.clone();
            let details = next.folders.get_mut(id).expect("registered folder");
            details.disconnected = true;
            node.persist(&next)?;
            registered.persisted = next;
            folder.active.store(false, Ordering::Release);
            registered.folders.remove(id);
            drop(registered);
            folder.refresh_markers(true)?;
            Ok(json!({}))
        }
        (Method::Post, ["link"]) => {
            let readonly = body.get("readonly").map_or(Ok(true), |flag| {
                flag.as_bool().context("readonly must be a boolean")
            })?;
            if !readonly && key.signer.is_none() {
                return Err(Forbidden.into());
            }
            ensure!(
                key.kind != b'F',
                "ciphertext-only shares cannot create links"
            );
            let key = if readonly { key.read_key() } else { key.text };
            let hosts: Vec<String> = body
                .get("hosts")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            let hosts = links::valid_hosts(hosts)?.join(",");
            let mut fields = vec![("s", key.as_str()), ("f", details.name.as_str())];
            if !hosts.is_empty() {
                fields.push(("h", hosts.as_str()));
            }
            let base = node
                .link_url
                .as_ref()
                .context("configure link_url to create a browser link")?;
            Ok(json!({"link": links::create(base, "folder", &fields)?}))
        }
        (Method::Post, ["rescan"]) => {
            let folder_id = details.local_id.clone().context("missing v1 folder ID")?;
            drop(registered);
            if !node.paused.load(Ordering::Acquire) {
                folder.scan()?;
                folder.notify_sync();
                node.wake_sync();
            }
            Ok(json!({"folderid": folder_id}))
        }
        (Method::Get | Method::Patch | Method::Put, ["files", file @ ..]) if file.len() <= 1 => {
            drop(registered);
            if !node.paused.load(Ordering::Acquire) {
                folder.scan()?;
            }
            if method != &Method::Get {
                let id = file.first().ok_or(NotFound)?;
                let download = body
                    .get("download")
                    .and_then(Value::as_bool)
                    .context("download must be a boolean")?;
                let remove = body.get("remove").map_or(Ok(false), |flag| {
                    flag.as_bool().context("remove must be a boolean")
                })?;
                ensure!(!remove || !download, "removal requires download=false");
                if remove && !folder.key.can_write() {
                    return Err(Forbidden.into());
                }
                if !folder.select(id, download, remove)? {
                    return Err(NotFound.into());
                }
                if remove {
                    return Ok(json!({"id": id, "removed": true}));
                }
            }
            let files = file_views(&folder)?;
            if let Some(id) = file.first() {
                return files
                    .into_iter()
                    .find(|row| row["id"].as_str() == Some(*id))
                    .ok_or_else(|| NotFound.into());
            }
            Ok(json!({"files": files}))
        }
        (Method::Get, ["archive"]) => {
            drop(registered);
            let path = query
                .split('&')
                .find_map(|field| field.strip_prefix("path="))
                .map(decode_query)
                .transpose()?
                .map(|path| {
                    path.split(|&byte| byte == b'/')
                        .map(<[u8]>::to_vec)
                        .collect::<Vec<_>>()
                });
            if let Some(path) = &path {
                ensure!(
                    (1..=32).contains(&path.len()) && path.iter().all(|part| visible_name(part)),
                    "invalid archive path"
                );
            }
            Ok(json!({"versions": folder.archives(path.as_ref())?}))
        }
        (Method::Post, ["archive", version, "restore"]) => {
            drop(registered);
            if !folder.key.can_write() {
                return Err(RequestError(403, "Restoring requires the read/write key").into());
            }
            let replace = body
                .get("replace")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let path = folder.restore(version, replace).map_err(|error| {
                if error.is::<ArchiveDestinationExcluded>() {
                    RequestError(409, "The destination is excluded from synchronization").into()
                } else {
                    error
                }
            })?;
            Ok(json!({"id": version, "path": path}))
        }
        _ => Err(NotFound.into()),
    }
}

fn file_views(folder: &Folder) -> Result<Vec<Value>> {
    let tree = folder.tree()?;
    let mut files = BTreeMap::new();
    for (wire, entry) in &tree.entries {
        let logical = folder.key.logical(entry.field("main")?)?;
        if logical.num("state")? == 1 && matches!(logical.num("type")?, 1..=3) {
            // An empty file, directory or symlink has no pieces to count.
            let count = logical.number_or("npieces", 0)?;
            let progress = if entry.number_or("have", 0)? == count
                && (count != 0 || folder.has_observation(wire))
            {
                100
            } else {
                0
            };
            let (path, row) = file_view(folder, &logical, progress)?;
            files.insert(path, row);
        }
    }
    for (logical, progress) in folder.partial_progress()? {
        let (path, row) = file_view(folder, &logical, progress)?;
        files.insert(path, row);
    }
    let mut rows: Vec<_> = files.into_values().collect();
    rows.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
    Ok(rows)
}

// A visible path cannot contain a literal backslash. Escape each invalid
// UTF-8 byte, preserving every valid Unicode character (including U+FFFD).
// The display form is unambiguous, but the raw byte path remains the key.
fn management_file_name(mut raw: &[u8]) -> String {
    use std::fmt::Write;
    let mut display = String::new();
    loop {
        match std::str::from_utf8(raw) {
            Ok(text) => {
                display.push_str(text);
                return display;
            }
            Err(error) => {
                let (valid, invalid) = raw.split_at(error.valid_up_to());
                display.push_str(std::str::from_utf8(valid).expect("valid UTF-8 prefix"));
                let count = error.error_len().unwrap_or(invalid.len());
                for byte in &invalid[..count] {
                    write!(&mut display, "\\x{byte:02x}").expect("write to String");
                }
                raw = &invalid[count..];
            }
        }
    }
}

fn file_view(
    folder: &Folder,
    logical: &crate::bencode::Value,
    progress: usize,
) -> Result<(RelativePath, Value)> {
    let path = read_path(logical.field("path")?)?;
    let id = hex::encode(sha1(&[&path.join(&b'/')]));
    let name = management_file_name(path.last().context("file has no name")?);
    let selected = folder.selected(&path);
    let display = management_file_name(&path.join(&b'/'));
    let mut row = json!({
        "id": id, "path": display, "name": name, "size": logical.number_or("size", 0)?,
        "type": logical.num("type")?, "progress": progress, "selectedfordownload": selected,
    });
    if let Some(link) = logical.get("link") {
        row["link"] = json!(String::from_utf8_lossy(link.bytes()?));
    }
    Ok((path, row))
}

fn decode_query(value: &str) -> Result<Vec<u8>> {
    let mut result = Vec::with_capacity(value.len());
    let mut input = value.as_bytes().iter();
    while let Some(&byte) = input.next() {
        match byte {
            b'+' => result.push(b' '),
            b'%' => {
                let pair = [
                    *input.next().context("truncated URL escape")?,
                    *input.next().context("truncated URL escape")?,
                ];
                let mut decoded = [0];
                hex::decode_to_slice(pair, &mut decoded).context("invalid URL escape")?;
                result.push(decoded[0]);
            }
            _ => result.push(byte),
        }
    }
    Ok(result)
}

fn load_config(path: Option<&Path>) -> Result<Config> {
    match path {
        Some(path) => {
            let value = read_config(path)?;
            startup_config::validate(&value)?;
            let config: Config = serde_json::from_value(value).context("invalid daemon config")?;
            ensure!(
                config.posix_fs_acl_mode <= 2,
                "posix_fs_acl_mode must be an integer from 0 to 2"
            );
            Ok(config)
        }
        None => Ok(Config::default()),
    }
}

fn outbound_peer_limit(configured: Option<usize>) -> Result<usize> {
    let limit = configured.unwrap_or(10);
    ensure!(
        (1..=16).contains(&limit),
        "max_parallel_peers must be an integer from 1 to 16"
    );
    Ok(limit)
}

/// Run the daemon until the process is stopped, using automatic mode selection.
pub fn serve(options: Options) -> Result<()> {
    serve_with_storage_protection(options, StorageProtection::Auto)
}

/// Run the daemon with an explicit local storage policy.
pub fn serve_with_storage_protection(
    options: Options,
    protection: StorageProtection,
) -> Result<()> {
    ensure!(
        protection != StorageProtection::Encrypted,
        "Encrypted daemon storage is not yet available"
    );
    let mut config = load_config(options.config.as_deref())?;
    config.max_parallel_peers = options.max_parallel_peers.or(config.max_parallel_peers);
    let storage = options
        .storage
        .clone()
        .or_else(|| config.storage_path.clone())
        .unwrap_or_else(|| PathBuf::from(".rustle-sync"));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&storage)?;
    let storage = storage.canonicalize()?;
    let _lock = crate::storage_lock::lock_storage(&storage)?;
    if protection == StorageProtection::Plain {
        match fs::symlink_metadata(storage.join("volume.key")) {
            Ok(_) => bail!("Plain mode refuses a protected volume"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("checking for volume protection"),
        }
    }
    match fs::symlink_metadata(storage.join("state.json")) {
        Ok(_) => bail!("Legacy Rust volume is not supported; v1 requires a separate volume"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking daemon state format"),
    }
    let settings = Settings::startup(&config)?;
    let discovery = Discovery::new(&config)?;
    let mapper = nat::PortMapper::new(&config)?;
    let directory = config
        .directory_root
        .clone()
        .unwrap_or_else(|| PathBuf::from("/"))
        .canonicalize()?;
    let address = options.listen.clone().unwrap_or_else(|| {
        let host = config.listening_address.as_deref().unwrap_or("0.0.0.0");
        let port = config.listening_port.unwrap_or(0);
        match host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port).to_string(),
            Err(_) => format!("{host}:{port}"),
        }
    });
    let enable_ipv6 = config.enable_ipv6.unwrap_or(true);
    let peer = crate::tcp_listener::bind_peer(&address, enable_ipv6)
        .with_context(|| format!("cannot bind peer listener at {address}"))?;
    let web = config.webui.clone().unwrap_or_default();
    let address = options
        .http
        .clone()
        .or_else(|| web.listen.clone())
        .unwrap_or_else(|| "127.0.0.1:8888".to_owned());
    let address = address
        .to_socket_addrs()?
        .next()
        .context("HTTP listener has no address")?;
    let auth = Arc::new(Management::new(web)?);
    ensure!(
        address.ip().is_loopback() || auth.configured() || auth.container,
        "a non-loopback HTTP listener requires credentials"
    );
    let listener =
        crate::tcp_listener::bind_tcp(address, false).context("cannot bind management listener")?;
    let tls = if auth.config.force_https {
        let certificate = fs::read(
            auth.config
                .ssl_certificate
                .as_ref()
                .context("HTTPS requires ssl_certificate")?,
        )?;
        let private_key = fs::read(
            auth.config
                .ssl_private_key
                .as_ref()
                .context("HTTPS requires ssl_private_key")?,
        )?;
        Some(crate::management_http::SslConfig {
            certificate,
            private_key,
        })
    } else {
        None
    };
    let server =
        Server::from_listener_with_limits(listener, tls, Some(MANAGEMENT_CONNECTION_LIMITS))
            .map_err(|error| anyhow!("cannot start management listener: {error}"))?;
    let peer_endpoint = peer.local_addr()?;
    let rescan = rescan_interval(options.interval, config.folder_rescan_interval)?;
    let sync = sync_interval(rescan);
    let dht_interval = dht_refresh_interval(config.dht_refresh_interval)?;
    // Keep explicit IPv6-only peer socket selection consistent on Windows.
    // Unix retains the existing UDP wildcard behavior.
    let dual_wildcard_udp = !cfg!(windows) || enable_ipv6;
    let utp = if config.enable_utp.unwrap_or(true)
        && (Protocols::allows(config.tunnel_protocols.as_ref(), "utp")
            || Protocols::allows(config.tracker_protocols.as_ref(), "utp"))
    {
        Some(crate::udp_listener::bind_peer_udp(
            peer_endpoint,
            |address| utp::Endpoint::bind_with_policy(address, dual_wildcard_udp),
        )?)
    } else {
        None
    };
    let mut dht_bootstrap = config.dht_bootstrap_nodes.clone().unwrap_or_default();
    dht_bootstrap.extend(
        config
            .folder_config
            .dht_nodes
            .iter()
            .flatten()
            .flat_map(tracker::Endpoint::addresses)
            .map(str::to_owned),
    );
    let dht_bootstrap = crate::dht::expand_bootstrap_nodes(dht_bootstrap);
    // Compare with the actual uTP binding, which can differ from the TCP port.
    let shared_udp = crate::udp_listener::dht_uses_peer_socket(
        utp.as_ref().map(|endpoint| endpoint.port()),
        config.dht_port,
    );
    // Hold a connection under the volume lock for the daemon lifetime.
    // Otherwise short-lived worker connections checkpoint the WAL on every
    // last close, turning small-file commits back into synchronous rewrites.
    let _store = sqlite_store::SqliteStore::initialize(&storage, None)?;
    _store.enable_wal()?;
    let mut dht = if config.enable_dht.unwrap_or(true) {
        let timeout = config.dht_query_timeout.unwrap_or(2.0);
        ensure!(
            timeout.is_finite() && timeout > 0.0 && timeout <= 86400.0,
            "invalid DHT query timeout"
        );
        let socket = match utp.as_ref().filter(|_| shared_udp) {
            Some(endpoint) => endpoint.socket()?,
            None => {
                let mut address = peer_endpoint;
                address.set_port(config.dht_port.unwrap_or(0));
                crate::udp_listener::bind_udp_with_policy(address, dual_wildcard_udp)?
            }
        };
        Some(
            Dht::new(
                socket,
                random(),
                &dht_bootstrap,
                dht_interval,
                Duration::from_secs(600),
                Duration::from_secs_f64(timeout),
            )?
            .persistent(storage.clone())?,
        )
    } else {
        None
    };
    let node = Arc::new(Node::load(
        storage,
        directory,
        config.sync_extended_attributes.unwrap_or(true),
        settings,
        peer.local_addr()?,
        server
            .server_addr()
            .to_ip()
            .context("unknown HTTP socket address")?,
        &options,
        &config,
        dht.as_ref(),
        dht_bootstrap,
        sync,
        utp,
    )?);
    node.configure_shares(&config)?;
    // Apply any already-visible linked-folder tombstones before serving peers.
    node.log(node.refresh_master());
    // The handlers only set a lock-free flag. The main loop owns shutdown.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, stop_signal as *const () as libc::sighandler_t);
        libc::signal(
            libc::SIGTERM,
            stop_signal as *const () as libc::sighandler_t,
        );
    }
    #[cfg(windows)]
    windows_shutdown::install().context("install Windows console shutdown handler")?;
    let network_check = config.network_check_interval.unwrap_or(5.0);
    ensure!(
        (0.0..=86400.0).contains(&network_check),
        "invalid network check interval"
    );
    let lan_mode = config
        .lan_discovery_mode
        .or(config.folder_defaults.lan_discovery_mode)
        .unwrap_or(3);
    ensure!(lan_mode <= 3, "invalid LAN discovery mode");
    let mut lan = Vec::new();
    let lan_bind = config
        .bind_interface
        .clone()
        .or_else(|| (!peer_endpoint.ip().is_unspecified()).then(|| peer_endpoint.ip().to_string()));
    if config.lan_discovery.unwrap_or(true) && lan_mode != 0 {
        let interface = lan_bind.as_deref();
        if peer_endpoint.is_ipv4() || peer_endpoint.ip().is_unspecified() {
            lan.push((
                false,
                Some(Lan::open(
                    lan_mode,
                    config.lan_port,
                    config.lan_group,
                    interface,
                )?),
            ));
        }
        if config.enable_ipv6.unwrap_or(true) && peer_endpoint.is_ipv6() && lan_mode & 1 != 0 {
            lan.push((
                true,
                Lan::open_v6(config.lan_port, config.lan_group6, interface, node.verbose)?,
            ));
        }
    }
    eprintln!(
        "Rustle Sync listening for peers at {} and management requests at {}",
        peer.local_addr()?,
        server.server_addr()
    );
    let incoming = Arc::clone(&node);
    thread::spawn(move || incoming.incoming(peer));
    if let Some(udp) = node.utp.as_ref().cloned() {
        let datagrams = dht.as_mut().filter(|_| shared_udp).map(Dht::share_socket);
        let state = Arc::clone(&node);
        eprintln!("Peer uTP UDP {}", udp.address()?);
        thread::spawn(move || {
            let weak = Arc::downgrade(&state);
            let handler: crate::utp::Handler = Arc::new(move |stream, remote| {
                if let Some(state) = weak.upgrade() {
                    state.start_incoming(Stream::Utp(stream, remote), None);
                }
            });
            let result = udp.run(state.utp_tunnels.then_some(handler), datagrams);
            state.log(result);
        });
    }
    let scheduler = Arc::clone(&node);
    thread::spawn(move || scheduler.schedule(sync));
    let job_scheduler = Arc::clone(&node);
    thread::spawn(move || {
        while !job_scheduler.stopping.load(Ordering::Acquire) {
            let generation = *job_scheduler.changes.0.lock().unwrap();
            job_scheduler.log(job_scheduler.check_jobs());
            let guard = job_scheduler.changes.0.lock().unwrap();
            let _wait = job_scheduler
                .changes
                .1
                .wait_timeout_while(guard, sync, |observed| *observed == generation)
                .unwrap();
        }
    });
    if network_check > 0.0 {
        let state = Arc::clone(&node);
        thread::spawn(move || state.watch_network(Duration::from_secs_f64(network_check.max(0.1))));
    }
    let scanner = Arc::clone(&node);
    let notifications = config.enable_file_system_notifications.unwrap_or(true);
    thread::spawn(move || scanner.scan_folders(rescan, notifications));
    for (ipv6, first) in lan {
        let discovery = Arc::clone(&node);
        let lan_bind = lan_bind.clone();
        let (port, group, group6) = (config.lan_port, config.lan_group, config.lan_group6);
        thread::spawn(move || {
            let mut initial = Some(first);
            while !discovery.stopping.load(Ordering::Acquire) {
                let generation = discovery.network_reloads.load(Ordering::Acquire);
                let service = if let Some(open) = initial.take() {
                    Ok(open)
                } else if ipv6 {
                    Lan::open_v6(port, group6, lan_bind.as_deref(), discovery.verbose)
                } else {
                    Lan::open(lan_mode, port, group, lan_bind.as_deref()).map(Some)
                };
                match service {
                    Ok(Some(service)) => discovery.log(service.run(
                        discovery.peer,
                        peer_endpoint.port(),
                        || discovery.lan_shares(),
                        |share, address, peer| discovery.discovered(share, address, peer),
                        || {
                            !discovery.stopping.load(Ordering::Acquire)
                                && discovery.network_reloads.load(Ordering::Acquire) == generation
                        },
                        discovery.verbose,
                    )),
                    Ok(None) => {}
                    Err(error) => discovery.log(Err(error)),
                }
                thread::sleep(Duration::from_millis(500));
            }
        });
    }
    if let Some(discovery) = discovery {
        let state = Arc::clone(&node);
        thread::spawn(move || discovery.run(state));
    }
    if let Some(dht) = dht {
        let state = Arc::clone(&node);
        thread::spawn(move || {
            let result = dht.run(
                || state.dht_announcement(shared_udp),
                || state.dht_shares(),
                || state.dht_configured.lock().unwrap().clone(),
                |address| state.observe_external(address),
                |hash, address| state.dht_found(hash, address),
            );
            state.log(result);
        });
    }
    let mapping = mapper.map(|mapper| {
        let state = Arc::clone(&node);
        thread::spawn(move || mapper.run(state))
    });
    node.diagnostics
        .record("system", "Diagnostics started", None);
    let sample_node = Arc::clone(&node);
    let diagnostic_sampler = thread::spawn(move || {
        while !sample_node.stopping.load(Ordering::Acquire) {
            sample_node.diagnostics.sample(&sample_node);
            sample_node.diagnostics.flush();
            for _ in 0..50 {
                if sample_node.stopping.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    let (requests, pending) = mpsc::sync_channel::<(Request, ManagementSlot)>(MANAGEMENT_WORKERS);
    let pending = Arc::new(Mutex::new(pending));
    let mut management_workers = Vec::new();
    for _ in 0..MANAGEMENT_WORKERS {
        let queue = Arc::clone(&pending);
        let state = Arc::clone(&node);
        let management = Arc::clone(&auth);
        management_workers.push(
            thread::Builder::new()
                .name("rustle-management".into())
                .spawn(move || {
                    while !state.stopping.load(Ordering::Acquire) {
                        let item = queue.lock().unwrap().recv();
                        let Ok((request, _slot)) = item else {
                            break;
                        };
                        if state.stopping.load(Ordering::Acquire) {
                            break;
                        }
                        handle(request, &state, &management);
                    }
                })?,
        );
    }
    drop(pending);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let result = loop {
        if SIGNAL_STOP.load(Ordering::Acquire) || node.stopping.load(Ordering::Acquire) {
            break Ok(());
        }
        // Apply backpressure before taking a request: dropping or replying to
        // an HTTP request can itself perform socket I/O.
        let Some(slot) = ManagementSlot::claim(&in_flight) else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(request)) => {
                if requests.send((request, slot)).is_err() {
                    break Err(anyhow!("management workers are unavailable"));
                }
            }
            Ok(None) => {}
            Err(error) => break Err(error.into()),
        }
    };
    node.stopping.store(true, Ordering::Release);
    drop(requests);
    // Give completed clients a chance to finish without making process
    // shutdown depend on an HTTP client's ability to send or read data.
    let deadline = Instant::now() + Duration::from_secs(1);
    while management_workers
        .iter()
        .any(|worker| !worker.is_finished())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(20));
    }
    for worker in management_workers
        .into_iter()
        .filter(|worker| worker.is_finished())
    {
        let _ = worker.join();
    }
    node.paused.store(true, Ordering::Release);
    // Reconciliation threads may still be unwinding local no-clobber or
    // archive staging errors. Close admission and wait for their private
    // staging cleanup, not network sessions or detached HTTP clients.
    crate::folder::drain_local_staging();
    let _ = diagnostic_sampler.join();
    node.diagnostics.flush_shutdown();
    if let Some(mapping) = mapping {
        let _ = mapping.join();
    }
    result
}

fn route_snapshot() -> Option<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        fs::read("/proc/net/route").ok()
    }
    #[cfg(target_os = "macos")]
    {
        nat::route_snapshot()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(test)]
mod management_io_tests {
    use super::*;

    #[test]
    fn verbose_session_exit_describes_success_and_error_without_full_peer_id() -> Result<()> {
        let (tunnel, _remote) = crate::wire::test_tunnels(b"fixture")?;
        let exit = SessionExit::new(&tunnel, true);
        let common =
            "transport=relay direction=inbound peer=02020202 remote=127.0.0.1:1 elapsed_ms=";
        let ok = exit.summary(&Ok(true));
        assert!(ok.contains(common));
        assert!(ok.ends_with(" outcome=ok"));
        assert!(!ok.contains(&hex::encode(tunnel.remote)));
        let eof = exit.summary(&Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()));
        assert!(eof.contains(common));
        assert!(eof.contains("outcome=error: UnexpectedEof:"));
        let other = exit.summary(&Err(anyhow::anyhow!("invalid frame\nsecond line\x1b")));
        assert!(other.ends_with("outcome=error: invalid frame\\nsecond line\\u{1b}"));
        assert!(!other.contains('\n'));
        assert!(!other.contains('\x1b'));
        assert!(SessionExit::new(&tunnel, false)
            .summary(&Ok(false))
            .contains("direction=outbound"));
        Ok(())
    }

    #[test]
    fn verbose_rejected_opening_only_adds_numeric_prefix_to_stderr_formatter() -> Result<()> {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair()?;
        let prefix = [0x01, 0x02, 0x03, 0x04];
        let error = Stream::Relayed(stream, "127.0.0.1:1".parse()?)
            .advanced_opening(prefix)
            .expect_err("unexpectedly accepted opening");
        assert_eq!(error.to_string(), "invalid advanced TLS opening length");
        assert_eq!(
            verbose_peer_error(&error),
            "invalid advanced TLS opening length: length=16909060 prefix=0x01020304"
        );
        Ok(())
    }

    #[test]
    fn pre_authentication_transport_failure_has_peer_io_context() -> Result<()> {
        let (socket, remote) = crate::bridge_stream::pair()?;
        drop(remote);
        let key = ShareKey::generate(Some(2), None)?;
        let result = Tunnel::connect(
            Stream::Relayed(socket, "127.0.0.1:12345".parse()?),
            crate::crypto::generate_peer_id(),
            &key.share,
            crate::wire::Credential::plain(key.password.clone()),
        );
        let error = result.err().context("closed peer unexpectedly accepted")?;
        assert!(error.is::<crate::wire::PeerTransientIo>(), "{error:#}");
        let underlying = error
            .downcast_ref::<io::Error>()
            .context("closed peer must retain the underlying I/O error")?;
        // On macOS the kernel may reject setsockopt on a closed socket
        // before the greeting write. Compare the actual OS error with an
        // independent, identical socket setup rather than relaxing it.
        let (mut control, closed) = crate::bridge_stream::pair()?;
        drop(closed);
        let expected = control
            .set_write_timeout(Some(crate::wire::IO_TIMEOUT))
            .and_then(|()| std::io::Write::write_all(&mut control, b"RESSN\0"))
            .expect_err("control socket has no peer");
        assert!(
            expected.kind() == io::ErrorKind::BrokenPipe
                || (cfg!(target_os = "macos") && expected.raw_os_error() == Some(libc::EINVAL)),
            "unexpected OS error from control: {expected:?}"
        );
        assert_eq!(underlying.kind(), expected.kind(), "{error:#}");
        assert_eq!(
            underlying.raw_os_error(),
            expected.raw_os_error(),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn contact_status_uses_live_direct_sessions_not_last_transport() {
        let mut history = PeerHistory::new();
        let share = vec![1; 20];
        let peer = [2; 20];
        let last_direct = Some(Instant::now());
        history.insert(
            (share.clone(), peer),
            PeerStatus {
                name: None,
                sessions: 2,
                direct_sessions: 1,
                last_seen: 0,
                transport: "relay", // Last opened tunnel does not describe all live sessions.
                address: None,
                last_direct,
                last_reconciled: None,
            },
        );
        assert_eq!(
            peer_contact_status(&history, &share, Some(peer)),
            (true, false, last_direct)
        );
        assert_eq!(
            peer_contact_status(&history, &share, None),
            (false, false, None)
        );
        assert_eq!(
            peer_contact_status(&history, &[9; 20], Some(peer)),
            (false, false, None)
        );
        assert_eq!(
            peer_contact_status(&history, &share, Some([9; 20])),
            (false, false, None)
        );
        let status = history.get_mut(&(share.clone(), peer)).unwrap();
        status.sessions -= 1;
        status.direct_sessions -= 1;
        status.transport = "tcp"; // Last direct session closed; a relay remains.
        assert_eq!(
            peer_contact_status(&history, &share, Some(peer)),
            (true, true, last_direct)
        );
        history.get_mut(&(share.clone(), peer)).unwrap().sessions = 0;
        assert_eq!(
            peer_contact_status(&history, &share, Some(peer)),
            (false, false, last_direct)
        );
    }

    #[test]
    fn transient_peer_alert_requires_recent_other_reconciliation() -> Result<()> {
        let mut history = PeerHistory::new();
        let share = vec![1; 20];
        let current = (share.clone(), [1; 20]);
        let other = (share.clone(), [2; 20]);
        let status = |last_reconciled| PeerStatus {
            name: None,
            sessions: 1,
            direct_sessions: 1,
            last_seen: crate::folder::now(),
            transport: "tcp",
            address: None,
            last_direct: None,
            last_reconciled,
        };
        let (mut tunnel, remote) = crate::wire::test_tunnels(&share)?;
        drop(remote);
        let error = tunnel.mux(3, [0; 4], b"peer closed").unwrap_err();
        assert!(error.is::<crate::wire::PeerTransientIo>());
        assert!(!redundant_peer_error(&history, &current, &error));
        history.insert(current.clone(), status(Some(Instant::now())));
        history.insert((vec![2; 20], [2; 20]), status(Some(Instant::now())));
        history.insert(other.clone(), status(None));
        assert!(!redundant_peer_error(&history, &current, &error));
        history.get_mut(&other).unwrap().last_reconciled =
            Some(Instant::now() - Duration::from_secs(31));
        assert!(redundant_peer_error(&history, &current, &error));
        history.get_mut(&other).unwrap().sessions = 0;
        assert!(redundant_peer_error(&history, &current, &error));
        let now = Instant::now();
        let grace = 3 * crate::peer::MAX_IDLE_POLL + crate::wire::IO_TIMEOUT;
        history.get_mut(&other).unwrap().last_reconciled = Some(now - grace);
        assert!(!redundant_peer_error(&history, &current, &error));
        history.get_mut(&other).unwrap().sessions = 1;
        assert!(redundant_peer_error(&history, &current, &error));
        history.get_mut(&other).unwrap().last_reconciled =
            Some(now - 3 * crate::peer::MAX_IDLE_POLL - crate::wire::OPERATION_TIMEOUT);
        assert!(!redundant_peer_error(&history, &current, &error));
        history.get_mut(&other).unwrap().last_reconciled = Some(Instant::now());
        assert!(redundant_peer_error(&history, &current, &error));
        let addr = "127.0.0.1:12345".parse()?;
        history.get_mut(&other).unwrap().address = Some(addr);
        assert!(!alternate_healthy_peer(
            &history,
            &share,
            Some(current.1),
            &[addr],
            now
        ));
        assert!(alternate_healthy_peer(
            &history,
            &share,
            Some(current.1),
            &[],
            now
        ));
        let local = anyhow::Error::new(io::Error::from(io::ErrorKind::WouldBlock));
        assert!(!redundant_peer_error(&history, &current, &local));
        assert!(!redundant_peer_error(
            &history,
            &current,
            &anyhow!("bad signature")
        ));
        Ok(())
    }

    #[test]
    fn posix_owner_mapping_requires_explicit_integer_mode() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("config.json");
        assert_eq!(load_config(None)?.posix_fs_acl_mode, 0);
        for value in [
            json!(true),
            json!(1.0),
            json!("2"),
            json!(null),
            json!(-1),
            json!(3),
        ] {
            fs::write(&path, json!({"posix_fs_acl_mode":value}).to_string())?;
            assert!(load_config(Some(&path)).is_err());
        }
        for mode in 0..=2 {
            fs::write(&path, json!({"posix_fs_acl_mode":mode}).to_string())?;
            assert_eq!(load_config(Some(&path))?.posix_fs_acl_mode, mode);
        }
        Ok(())
    }

    #[test]
    fn application_slots_are_bounded_and_reusable() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<_> = (0..MANAGEMENT_WORKERS)
            .map(|_| ManagementSlot::claim(&in_flight).unwrap())
            .collect();
        assert!(ManagementSlot::claim(&in_flight).is_none());
        slots.pop();
        assert!(ManagementSlot::claim(&in_flight).is_some());
    }

    #[test]
    fn late_observed_dht_endpoint_is_not_dialed_but_known_host_still_is() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let storage = tmp.path().join("state");
        let root = tmp.path().join("share");
        fs::create_dir(&storage)?;
        fs::create_dir(&root)?;
        let _store = sqlite_store::SqliteStore::initialize(&storage, None)?;
        let bound = TcpListener::bind("127.0.0.1:0")?;
        let mapped = TcpListener::bind("127.0.0.1:0")?;
        mapped.set_nonblocking(true)?;
        let address = mapped.local_addr()?;
        let config = Config::default();
        let node = Node::load(
            storage,
            tmp.path().canonicalize()?,
            false,
            Settings::startup(&config)?,
            bound.local_addr()?,
            "127.0.0.1:0".parse()?,
            &Options::default(),
            &config,
            None,
            Vec::new(),
            Duration::from_secs(1),
            None,
        )?;
        let folder = Arc::new(Folder::new(
            root,
            ShareKey::generate(Some(2), None)?,
            tmp.path().join("index"),
            node.peer,
            false,
            Preferences::default(),
        )?);

        // The queued address predates the observation. At the connection
        // boundary the listener must remain untouched.
        let queued: KnownHost = address.into();
        node.observe_external(address);
        assert_eq!(
            node.connect_direct(
                queued.clone(),
                Arc::clone(&folder),
                None,
                false,
                false,
                true
            )
            .0,
            DirectOutcome::Skipped
        );
        assert_eq!(
            mapped.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // The same address supplied as an explicit host is not anonymous DHT
        // data. Close the accepted control connection immediately so no peer
        // protocol or external traffic is needed.
        let accept = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match mapped.accept() {
                    Ok(_) => return true,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => return false,
                }
            }
        });
        assert_eq!(
            node.connect_direct(queued, folder, None, false, false, false)
                .0,
            DirectOutcome::Failed
        );
        assert!(accept.join().expect("control listener thread"));
        Ok(())
    }

    #[test]
    fn known_direct_attempts_are_single_flight_and_relay_releases_only_its_lease() {
        let mut contacts = Contacts::default();
        let peer = [1; 20];
        let owner = ("share".to_owned(), peer);
        let primary = ("share".to_owned(), "primary".to_owned(), false);
        let alternate = ("share".to_owned(), "alternate".to_owned(), true);
        let independent = ("share".to_owned(), "other".to_owned(), false);
        let third = ("share".to_owned(), "third".to_owned(), false);
        let anonymous = ("share".to_owned(), "anonymous".to_owned(), false);
        assert!(contacts.begin_direct(&primary, Some(peer)));
        assert!(!contacts.begin_direct(&alternate, Some(peer)));
        assert!(contacts.begin_direct(&independent, Some([2; 20])));
        assert!(contacts.begin_direct(&anonymous, None));
        assert!(!contacts.begin_direct(&anonymous, None));

        // Primary switched to relay before its worker finished.
        contacts.release_direct(&primary, Some(&owner));
        assert!(contacts.begin_direct(&alternate, Some(peer)));
        contacts.release_direct(&primary, Some(&owner));
        assert!(!contacts.begin_direct(&third, Some(peer)));
        contacts.release_direct(&alternate, Some(&owner));
        contacts.active.remove(&primary);
        assert!(contacts.begin_direct(&third, Some(peer)));
    }

    #[test]
    fn direct_worker_completion_is_independent_of_relay_lease_cooldown_and_results() {
        let mut contacts = Contacts::default();
        let peer = [1; 20];
        let owner = ("share".to_owned(), peer);
        let a = ("share".to_owned(), "unreachable-a".to_owned(), false);
        let b = ("share".to_owned(), "unreachable-b".to_owned(), true);
        let revision = (1, 2, 3, true, true);
        let mut now = Instant::now();
        for (i, delay) in [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]
            .into_iter()
            .enumerate()
        {
            assert!(contacts.begin_relay(&owner, now, revision));
            for key in [&a, &b] {
                assert!(contacts.begin_direct(key, Some(peer)));
                contacts.finish_direct(
                    key,
                    Some(&owner),
                    now,
                    revision,
                    revision,
                    DirectOutcome::Failed,
                );
                let attempt = &contacts.started[key];
                assert_eq!(attempt.failures, (i as u32 + 1).min(9));
                assert!(
                    attempt.waiting(now + Duration::from_secs(delay) - Duration::from_millis(1))
                );
                assert!(!attempt.waiting(now + Duration::from_secs(delay)));
                assert!(
                    !contacts.begin_relay(&owner, now, revision),
                    "one held lease per peer"
                );
            }
            // A real relay failure starts its own cooldown; successful/idle
            // fallback clears or spaces only the relay's own contact history.
            let result = if i % 2 == 0 { Ok(None) } else { Ok(Some(true)) };
            contacts.finish_relay(&owner, now, revision, true, &result);
            if i % 2 == 0 {
                assert!(!contacts.begin_relay(&owner, now, revision));
            }
            for key in [&a, &b] {
                let attempt = &contacts.started[key];
                assert_eq!(attempt.retry_at, Some(now + Duration::from_secs(delay)));
                assert!(attempt.idle.is_none());
            }
            // A candidate skipped after another one authenticates must leave
            // the direct retry deadline and failure count untouched.
            let last = contacts.started[&a].started;
            assert!(contacts.begin_direct(&a, Some(peer)));
            contacts.finish_direct(
                &a,
                Some(&owner),
                now + Duration::from_millis(1),
                revision,
                revision,
                DirectOutcome::Skipped,
            );
            assert_eq!(contacts.started[&a].started, last);
            assert_eq!(
                contacts.started[&a].retry_at,
                Some(now + Duration::from_secs(delay))
            );
            now += Duration::from_secs(310);
        }
        assert!(contacts.begin_direct(&a, Some(peer)));
        contacts.finish_direct(
            &a,
            Some(&owner),
            now,
            revision,
            revision,
            DirectOutcome::Reconciled { idle: false },
        );
        assert_eq!(contacts.started[&a].failures, 0);
        assert!(contacts.started[&a].retry_at.is_none());
        assert_eq!(contacts.started[&b].failures, 9);
        assert!(contacts.begin_direct(&a, Some(peer)));
        contacts.finish_direct(
            &a,
            Some(&owner),
            now,
            revision,
            revision,
            DirectOutcome::Reconciled { idle: true },
        );
        assert!(contacts.started[&a].idle.is_some());
        assert!(contacts.begin_direct(&a, Some(peer)));
        contacts.finish_direct(
            &a,
            Some(&owner),
            now,
            revision,
            revision,
            DirectOutcome::Failed,
        );
        assert_eq!(
            contacts.started[&a].retry_at,
            Some(now + Duration::from_secs(2))
        );
        let reloaded = (1, 2, 4, true, true);
        assert!(contacts.begin_direct(&a, Some(peer)));
        contacts.finish_direct(
            &a,
            Some(&owner),
            now,
            revision,
            reloaded,
            DirectOutcome::Failed,
        );
        assert!(
            !contacts.started.contains_key(&a),
            "old network cannot reinstall failure history"
        );
    }

    #[test]
    fn independently_scheduled_relay_workers_share_the_outbound_capacity() {
        let mut contacts = Contacts::default();
        let peer = ("share".to_owned(), [1; 20]);
        let direct = ("share".to_owned(), "a".to_owned(), false);
        let now = Instant::now();
        let revision = (1, 2, 3, true, true);
        assert!(contacts.has_capacity("share", 1));
        assert!(contacts.begin_relay(&peer, now, revision));
        assert!(!contacts.has_capacity("share", 1));
        assert!(contacts.has_capacity("other", 1));
        assert!(contacts.has_capacity("share", 2));
        assert!(contacts.begin_direct(&direct, Some(peer.1)));
        assert!(!contacts.has_capacity("share", 2));
        contacts.finish_direct(
            &direct,
            Some(&peer),
            now,
            revision,
            revision,
            DirectOutcome::Failed,
        );
        assert!(contacts.has_capacity("share", 2));
        contacts.finish_relay(&peer, now, revision, true, &Ok(Some(false)));
        assert!(contacts.has_capacity("share", 1));
        assert!(contacts.started[&direct].waiting(now));
    }

    #[test]
    fn rediscovery_and_network_change_forget_only_inactive_failed_routes() {
        let now = Instant::now();
        let mut contacts = Contacts::default();
        let failed = ("share".to_owned(), "failed".to_owned(), false);
        let active = ("share".to_owned(), "active".to_owned(), false);
        let successful = ("share".to_owned(), "success".to_owned(), false);
        for key in [&failed, &active, &successful] {
            let mut attempt = ContactAttempt::new(now);
            attempt.finish(now, *key == successful);
            contacts.started.insert(key.clone(), attempt);
        }
        contacts.active.insert(active.clone());
        contacts.forget_failed_route(&active);
        contacts.forget_failed_route(&successful);
        assert!(contacts.started.contains_key(&active));
        assert!(contacts.started.contains_key(&successful));
        contacts.forget_failed_route(&failed);
        assert!(!contacts.started.contains_key(&failed));

        let mut attempt = ContactAttempt::new(now);
        attempt.finish(now, false);
        contacts.started.insert(failed.clone(), attempt);
        contacts.forget_inactive_failures();
        assert!(!contacts.started.contains_key(&failed));
        assert!(contacts.started.contains_key(&active));
        assert!(contacts.started.contains_key(&successful));
    }

    #[test]
    fn failed_contacts_back_off_from_completion_and_success_resets() {
        let mut now = Instant::now();
        let mut attempt = ContactAttempt::new(now);
        assert!(!attempt.waiting(now));
        for seconds in [2, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
            // A connection may take longer than its retry delay; wait after
            // completion rather than spending the interval in the handshake.
            now += Duration::from_secs(310);
            attempt.finish(now, false);
            let due = now + Duration::from_secs(seconds);
            assert!(attempt.waiting(due - Duration::from_millis(1)));
            assert!(!attempt.waiting(due));
            now = due;
        }
        attempt.finish(now, true);
        assert!(!attempt.waiting(now));
        attempt.finish(now, false);
        assert_eq!(attempt.retry_at, Some(now + Duration::from_secs(2)));
    }

    #[test]
    fn direct_upgrade_delay_backs_off_and_resets_on_success() {
        let mut now = Instant::now();
        let base = Duration::from_secs(10);
        let mut attempt = ContactAttempt::new(now);
        assert_eq!(attempt.direct_upgrade_delay(base), Duration::from_secs(10));
        for seconds in [20, 40, 80, 160, 300, 300] {
            now += Duration::from_secs(seconds);
            attempt.finish(now, false);
            assert_eq!(
                attempt.direct_upgrade_delay(base),
                Duration::from_secs(seconds)
            );
        }
        attempt.finish(now, true);
        assert_eq!(attempt.direct_upgrade_delay(base), base);
        assert_eq!(attempt.direct_upgrade_delay(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn idle_contacts_back_off_only_for_unchanged_revisions() {
        let now = Instant::now();
        let revision = (1, 2, 3, true, true);
        let mut attempt = ContactAttempt::new(now);
        attempt.finish_idle(now, revision);
        assert!(!attempt.idle_waiting(now, revision));
        attempt.finish_idle(now + Duration::from_secs(3), revision);
        assert!(!attempt.idle_waiting(now + Duration::from_secs(3), revision));
        let now = now + OUTBOUND_IDLE_WARMUP;
        attempt.finish_idle(now, revision);
        assert!(attempt.idle_waiting(now + Duration::from_secs(5), revision));
        assert!(!attempt.idle_waiting(now + Duration::from_secs(6), revision));
        let now = now + Duration::from_secs(6);
        attempt.finish_idle(now, revision);
        assert!(attempt.idle_waiting(now + Duration::from_secs(11), revision));
        assert!(!attempt.idle_waiting(now + Duration::from_secs(12), revision));
        for changed in [
            (2, 2, 3, true, true),
            (1, 3, 3, true, true),
            (1, 2, 4, true, true),
            (1, 2, 3, true, false),
        ] {
            assert!(!attempt.idle_waiting(now, changed));
        }
        attempt.finish(now, false);
        assert!(!attempt.idle_waiting(now, revision));
        assert!(attempt.waiting(now));
        attempt.finish(now, true);
        assert!(!attempt.waiting(now));
        attempt.finish_idle(now, revision);
        assert!(!attempt.idle_waiting(now, revision));
        // Even a single new revision during the quiet interval restarts it.
        let changed = (2, 2, 3, true, true);
        let now = now + Duration::from_secs(3);
        attempt.finish_idle(now, changed);
        let now = now + Duration::from_secs(3);
        attempt.finish_idle(now, changed);
        assert!(!attempt.idle_waiting(now, changed));
        let now = now + Duration::from_secs(3);
        attempt.finish_idle(now, changed);
        assert!(attempt.idle_waiting(now, changed));
    }

    #[test]
    fn relay_fallback_lease_and_idle_history_are_shared_by_peer_not_route() {
        let mut contacts = Contacts::default();
        let key = ("share".to_owned(), [1; 20]);
        let other_peer = ("share".to_owned(), [2; 20]);
        let other_share = ("other".to_owned(), [1; 20]);
        let now = Instant::now();
        let revision = (1, 2, 3, true, true);
        let changed = (1, 3, 3, true, true);
        assert!(contacts.begin_relay(&key, now, revision));
        // A second advertised endpoint of the same peer cannot initiate
        // another relay, but a different authenticated peer/share may.
        assert!(!contacts.begin_relay(&key, now, revision));
        assert!(contacts.begin_relay(&other_peer, now, revision));
        assert!(contacts.begin_relay(&other_share, now, revision));
        contacts.finish_relay(&key, now, revision, true, &Ok(Some(true)));
        let now = now + OUTBOUND_IDLE_WARMUP;
        assert!(contacts.begin_relay(&key, now, revision));
        contacts.finish_relay(&key, now, revision, true, &Ok(Some(true)));
        assert!(!contacts.begin_relay(&key, now + Duration::from_secs(5), revision));
        assert!(contacts.begin_relay(&key, now + Duration::from_secs(5), changed));
        contacts.finish_relay(
            &key,
            now + Duration::from_secs(5),
            changed,
            false,
            &Ok(None),
        );
        assert!(!contacts.begin_relay(&key, now + Duration::from_secs(6), changed));
        assert!(contacts.begin_relay(&key, now + Duration::from_secs(7), changed));
    }

    #[test]
    fn outbound_peer_limit_defaults_to_ten_and_enforces_the_supported_range() -> Result<()> {
        assert_eq!(outbound_peer_limit(None)?, 10);
        assert_eq!(outbound_peer_limit(Some(1))?, 1);
        assert_eq!(outbound_peer_limit(Some(16))?, 16);
        assert!(outbound_peer_limit(Some(0)).is_err());
        assert!(outbound_peer_limit(Some(17)).is_err());
        Ok(())
    }

    #[test]
    fn dht_refresh_defaults_to_three_minutes_and_accepts_fractional_seconds() -> Result<()> {
        assert_eq!(dht_refresh_interval(None)?, Duration::from_secs(180));
        assert_eq!(dht_refresh_interval(Some(0.1))?, Duration::from_millis(100));
        assert_eq!(
            dht_refresh_interval(Some(86400.0))?,
            Duration::from_secs(86400)
        );
        for invalid in [0.09, 86401.0, f64::NAN, f64::INFINITY] {
            assert!(dht_refresh_interval(Some(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn rescan_interval_defaults_to_600s_and_decouples_sync_interval() -> Result<()> {
        let default_rescan = rescan_interval(None, None)?;
        assert_eq!(default_rescan, Duration::from_secs(600));
        assert_eq!(sync_interval(default_rescan), MAX_SYNC_INTERVAL);

        let long_rescan = rescan_interval(None, Some(3600.0))?;
        assert_eq!(long_rescan, Duration::from_secs(3600));
        assert_eq!(sync_interval(long_rescan), MAX_SYNC_INTERVAL);

        let fast_rescan = rescan_interval(Some(0.25), Some(600.0))?;
        assert_eq!(fast_rescan, Duration::from_millis(250));
        assert_eq!(sync_interval(fast_rescan), Duration::from_millis(250));

        assert!(rescan_interval(Some(0.05), None).is_err());
        assert!(rescan_interval(None, Some(90000.0)).is_err());
        Ok(())
    }

    #[test]
    fn sample_config_strips_comments_and_validates() -> Result<()> {
        let decoded = startup_config::strip_json_comments(SAMPLE_CONFIG.as_bytes())?;
        let value: Value = serde_json::from_slice(&decoded)?;
        assert_eq!(value, json!({}));
        startup_config::validate(&value)?;
        Ok(())
    }
}
