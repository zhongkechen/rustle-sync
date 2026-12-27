// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{atomic::Ordering, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::sqlite_store::SqliteStore;
use crate::relay::Client;
use crate::tracker::{self, Endpoint, SyncConf};
use crate::wire::PeerId;

use super::{Config, Contact, KnownHost, Node, Preferences, Registered};

type PeerAddresses = (String, Option<PeerId>, SocketAddr, bool);
pub(super) type Discovered = HashMap<PeerAddresses, Observation>;

pub(super) struct Observation {
    first_seen: Instant,
    expires: Instant,
    last_seen: i64,
}

impl Observation {
    fn observe(peers: &mut Discovered, address: PeerAddresses, ttl: Duration) {
        let now = Instant::now();
        if let Some(existing) = peers.get_mut(&address) {
            existing.expires = now + ttl;
            existing.last_seen = crate::folder::now();
        } else {
            if peers.len() >= 4096 {
                peers.retain(|_, observation| observation.expires > now);
            }
            if peers.len() >= 4096 {
                return;
            }
            peers.insert(
                address,
                Self {
                    first_seen: now,
                    expires: now + ttl,
                    last_seen: crate::folder::now(),
                },
            );
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Cached {
    source: String,
    conf: SyncConf,
}

pub(super) struct Discovery {
    source: Option<String>,
    initial: Vec<Endpoint>,
    relays: Vec<Endpoint>,
    refresh: Duration,
    interval: Duration,
    all_trackers: bool,
}

impl Discovery {
    pub(super) fn new(config: &Config) -> Result<Option<Self>> {
        let source = config.sync_conf_url.clone();
        let initial = config
            .trackers
            .as_ref()
            .or(config.folder_config.trackers.as_ref())
            .cloned()
            .unwrap_or_default();
        let relays = config
            .relays
            .as_ref()
            .or(config.folder_config.relays.as_ref())
            .cloned()
            .unwrap_or_default();
        if source.is_none() && initial.is_empty() && relays.is_empty() {
            return Ok(None);
        }
        ensure!(
            source.as_ref().is_none_or(|url| !url.trim().is_empty()),
            "empty sync.conf source"
        );
        let refresh = config.config_refresh_interval.unwrap_or(3600.0);
        let mode = config.tracker_mode.as_deref().unwrap_or("ha");
        ensure!(matches!(mode, "lb" | "ha"), "tracker_mode must be lb or ha");
        let interval = config.tracker_refresh_interval.unwrap_or(300.0);
        ensure!(
            (0.0..=86400.0 * 365.0).contains(&refresh) && (0.1..=86400.0).contains(&interval),
            "invalid discovery refresh interval"
        );
        Ok(Some(Self {
            source,
            initial,
            relays,
            refresh: Duration::from_secs_f64(refresh),
            interval: Duration::from_secs_f64(interval),
            all_trackers: mode == "ha",
        }))
    }

    pub(super) fn run(self, node: Arc<Node>) {
        let mut endpoints = self.initial;
        let mut relays = self.relays;
        let mut connections = BTreeMap::new();
        if let Some(source) = &self.source {
            if let Some(saved) = SqliteStore::open(&node.storage)
                .and_then(|store| store.setting::<Cached>("discovery.tracker_cache"))
                .ok()
                .flatten()
            {
                if saved.source == *source {
                    node.refresh_dht_seeds(saved.conf.dht_nodes.as_deref());
                    endpoints = saved.conf.trackers.unwrap_or(endpoints);
                    relays = saved.conf.relays.unwrap_or(relays);
                }
            }
        }
        let mut reload = Instant::now();
        let mut retry_relays = Instant::now();
        let mut due = HashMap::new();
        let mut network = node.network_reloads.load(Ordering::Acquire);
        let minimum = Duration::from_millis(250);
        while !node.stopping.load(Ordering::Acquire) {
            let current = node.network_reloads.load(Ordering::Acquire);
            if current != network {
                network = current;
                reload = Instant::now();
                retry_relays = reload;
                due.clear();
                node.refresh_relays(&[], &mut connections);
            }
            if let Some(source) = self.source.as_deref().filter(|_| Instant::now() >= reload) {
                match SyncConf::fetch(source) {
                    Ok(conf) => {
                        node.refresh_dht_seeds(conf.dht_nodes.as_deref());
                        let refresh = conf
                            .refresh
                            .map(|seconds| Duration::from_secs(seconds.clamp(1, 86400 * 365)))
                            .unwrap_or(self.refresh.max(Duration::from_secs(1)));
                        reload = Instant::now() + refresh;
                        if let Ok(mut store) = SqliteStore::open(&node.storage) {
                            let _ = store.put_settings(&[(
                                "discovery.tracker_cache",
                                Cached {
                                    source: source.to_owned(),
                                    conf: conf.clone(),
                                },
                            )]);
                        }
                        if let Some(trackers) = conf.trackers {
                            endpoints = trackers;
                            due.clear();
                        }
                        if let Some(updated) = conf.relays {
                            relays = updated;
                            retry_relays = Instant::now();
                        }
                    }
                    Err(error) => {
                        node.log(Err(error));
                        reload = Instant::now() + Duration::from_secs(10);
                    }
                }
            }
            if Instant::now() >= retry_relays {
                node.refresh_relays(&relays, &mut connections);
                retry_relays = Instant::now() + Duration::from_secs(2);
            }
            let shares = node.tracker_shares();
            due.retain(|id, _| shares.contains_key(id));
            if !endpoints.is_empty() {
                for (share, invite) in shares {
                    if due.get(&share).is_some_and(|&time| time > Instant::now()) {
                        continue;
                    }
                    let mut contacted = false;
                    let interval = if invite {
                        self.interval.min(Duration::from_secs(2))
                    } else {
                        self.interval
                    };
                    let preferred = (!self.all_trackers)
                        .then(|| tracker::preferred(&endpoints, &share))
                        .flatten();
                    for endpoint in endpoints
                        .iter()
                        .filter(|endpoint| {
                            !preferred.is_some_and(|selected| !std::ptr::eq(*endpoint, selected))
                        })
                        .take(16)
                    {
                        match node.query_tracker(endpoint, &share) {
                            Ok(candidates) => {
                                for candidate in candidates {
                                    node.tracker_found(&share, candidate, interval);
                                }
                                contacted = true;
                            }
                            Err(error) => node.log(Err(error)),
                        }
                    }
                    due.insert(
                        share,
                        Instant::now()
                            + if contacted {
                                interval
                            } else {
                                interval.min(Duration::from_secs(10))
                            },
                    );
                }
            }
            thread::sleep(minimum);
        }
    }
}

impl Node {
    fn mapped_address(&self) -> Option<SocketAddr> {
        self.mapping
            .lock()
            .unwrap()
            .as_ref()
            .map(|mapping| SocketAddr::from((mapping.ip, mapping.port)))
    }

    fn advertised_port(&self, mapped: Option<SocketAddr>) -> u16 {
        mapped.map_or_else(
            || {
                if self.external_port == 0 {
                    self.peer_endpoint.port()
                } else {
                    self.external_port
                }
            },
            |address| address.port(),
        )
    }

    pub(super) fn dht_announcement(&self, shared: bool) -> (u16, bool) {
        if self.tcp_enabled {
            (self.advertised_port(self.mapped_address()), false)
        } else {
            let port = self
                .utp
                .as_ref()
                .filter(|_| self.utp_tunnels)
                .and_then(|endpoint| endpoint.address().ok())
                .map_or(0, |address| address.port());
            (port, shared)
        }
    }

    fn query_tracker(&self, tracker: &Endpoint, share: &[u8]) -> Result<Vec<tracker::Candidate>> {
        let announced = self.mapped_address();
        let port = if self.tcp_enabled || self.relay_enabled {
            self.advertised_port(announced)
        } else {
            0
        };
        let udp_port = self
            .utp
            .as_ref()
            .filter(|_| self.utp_tunnels)
            .map(|endpoint| endpoint.address().map(|addr| addr.port()))
            .transpose()?
            .unwrap_or_default();
        let mut local = self.peer_endpoint;
        local.set_port(port);
        let announcement = tracker::Announcement {
            local,
            external: announced,
            port,
            udp: udp_port,
        };
        if let Some(udp) = self.utp.as_ref().filter(|_| self.utp_tracker) {
            match tracker::query(tracker, &announcement, self.peer, share, Some(udp)) {
                Ok(result) => return Ok(result),
                Err(error) if self.tcp_tracker => self.log(Err(error)),
                Err(error) => return Err(error),
            }
        }
        ensure!(
            self.tcp_tracker,
            "Tracker connection has no enabled transport"
        );
        tracker::query(tracker, &announcement, self.peer, share, None)
    }

    fn refresh_relays(
        self: &Arc<Self>,
        endpoints: &[Endpoint],
        clients: &mut BTreeMap<Vec<String>, Arc<Client>>,
    ) {
        let enabled = self.relay_enabled
            && !self.paused.load(Ordering::Acquire)
            && self
                .registered
                .lock()
                .unwrap()
                .persisted
                .folders
                .values()
                .any(|entry| !entry.disconnected && !entry.prefs.paused && entry.prefs.relay);
        let wanted: BTreeMap<_, _> = endpoints
            .iter()
            .take(8)
            .filter(|_| enabled)
            .map(|endpoint| {
                (
                    endpoint.addresses().map(str::to_owned).collect::<Vec<_>>(),
                    endpoint,
                )
            })
            .collect();
        clients.retain(|key, client| {
            let keep = wanted.contains_key(key) && client.alive();
            if !keep {
                client.shutdown();
            }
            keep
        });
        for (key, endpoint) in wanted {
            if clients.contains_key(&key) {
                continue;
            }
            let node = Arc::downgrade(self);
            match Client::register(
                endpoint,
                self.peer,
                Arc::new(move |stream, peer| {
                    if let Some(node) = node.upgrade() {
                        node.start_incoming(stream, Some(peer));
                    }
                }),
            ) {
                Ok(client) => {
                    clients.insert(key, client);
                }
                Err(error) => self.log(Err(error)),
            }
        }
        *self.relay_clients.lock().unwrap() = clients.values().cloned().collect();
    }

    fn refresh_dht_seeds(&self, nodes: Option<&[Endpoint]>) {
        let Some(nodes) = nodes.filter(|_| self.dht_port != 0) else {
            return;
        };
        let addresses = nodes
            .iter()
            .take(256)
            .flat_map(Endpoint::addresses)
            .filter_map(|text| text.to_socket_addrs().ok())
            .flatten()
            .map(tracker::canonical_address)
            .collect::<BTreeSet<_>>();
        *self.dht_configured.lock().unwrap() = addresses.into_iter().collect();
    }

    fn tracker_shares(&self) -> BTreeMap<Vec<u8>, bool> {
        if self.paused.load(Ordering::Acquire) {
            return BTreeMap::new();
        }
        let state = self.registered.lock().unwrap();
        state
            .persisted
            .folders
            .iter()
            .filter(|(_, entry)| {
                !entry.disconnected && entry.prefs.usetracker && !entry.prefs.paused
            })
            .map(|(id, _)| (state.folders[id].key.share.clone(), false))
            .chain(self.advanced.lock().unwrap().discovery_shares(true))
            .collect()
    }

    fn tracker_found(
        self: &Arc<Self>,
        share: &[u8],
        candidate: tracker::Candidate,
        interval: Duration,
    ) {
        if self.peer == candidate.peer {
            return;
        }
        if !candidate.utp {
            self.advanced_discovered(share, candidate.address, candidate.peer, true);
        }
        if let Some(udp) = self
            .utp
            .as_ref()
            .filter(|_| candidate.utp && self.utp_tunnels)
        {
            udp.punch(candidate.address);
        }
        let mut peers = self.discovered_peers.lock().unwrap();
        Observation::observe(
            &mut peers,
            (
                hex::encode(share),
                Some(candidate.peer),
                candidate.address,
                candidate.utp,
            ),
            (3 * interval).max(Duration::from_secs(10)),
        );
    }

    pub(super) fn dht_shares(&self) -> BTreeSet<[u8; 20]> {
        if self.paused.load(Ordering::Acquire) {
            return BTreeSet::new();
        }
        let state = self.registered.lock().unwrap();
        state
            .persisted
            .folders
            .iter()
            .filter(|(_, entry)| {
                !entry.disconnected && entry.prefs.searchdht && !entry.prefs.paused
            })
            .map(|(id, _)| state.folders[id].key.share[..20].try_into().unwrap())
            .collect()
    }

    pub(super) fn record_self_endpoint(&self, address: SocketAddr) {
        let now = Instant::now();
        let expires = now + Duration::from_secs(3600);
        {
            let mut self_eps = self.self_endpoints.lock().unwrap();
            self_eps.retain(|_, exp| *exp > now);
            if self_eps.len() < 256 || self_eps.contains_key(&address) {
                self_eps.insert(address, expires);
            }
        }
        self.discovered_peers
            .lock()
            .unwrap()
            .retain(|(_, peer, addr, _), _| !(peer.is_none() && *addr == address));
    }

    pub(super) fn is_self_endpoint(&self, address: SocketAddr) -> bool {
        if address == self.peer_endpoint || self.mapped_address() == Some(address) {
            return true;
        }
        let port = address.port();
        if (address.ip().is_loopback() || address.ip() == self.peer_endpoint.ip())
            && (port == self.peer_endpoint.port()
                || port == self.advertised_port(self.mapped_address()))
        {
            return true;
        }
        let now = Instant::now();
        let mut self_eps = self.self_endpoints.lock().unwrap();
        self_eps.retain(|_, exp| *exp > now);
        self_eps.contains_key(&address)
    }

    pub(super) fn dht_found(&self, hash: [u8; 20], address: SocketAddr) {
        if self.is_self_endpoint(address) {
            return;
        }
        let state = self.registered.lock().unwrap();
        let mut peers = self.discovered_peers.lock().unwrap();
        for (id, folder) in &state.folders {
            if state.persisted.folders[id].prefs.searchdht && folder.key.share[..20] == hash {
                Observation::observe(
                    &mut peers,
                    (id.clone(), None, address, false),
                    Duration::from_secs(600),
                );
            }
        }
    }

    pub(super) fn observe_lan_peer(&self, share: &str, peer: PeerId, address: SocketAddr) {
        if peer != self.peer {
            Observation::observe(
                &mut self.lan_discovered_peers.lock().unwrap(),
                (share.to_owned(), Some(peer), address, false),
                Duration::from_secs(60),
            );
        }
    }

    pub(super) fn extend_candidate_roster(
        &self,
        share: &str,
        prefs: &Preferences,
        statuses: &mut Vec<Value>,
    ) {
        let now = Instant::now();
        let mut candidates = Vec::new();
        for (store, lan) in [
            (&self.discovered_peers, false),
            (&self.lan_discovered_peers, true),
        ] {
            let store = store.lock().unwrap();
            for ((id, peer, address, _), observation) in store.iter() {
                let enabled = if lan {
                    prefs.searchlan
                } else if peer.is_some() {
                    prefs.usetracker
                } else {
                    prefs.searchdht
                };
                if enabled
                    && id == share
                    && observation.expires > now
                    && (peer.is_some() || !self.is_self_endpoint(*address))
                {
                    candidates.push((*peer, *address, observation.last_seen));
                }
            }
        }
        append_candidate_roster(statuses, candidates);
    }

    pub(super) fn discovered_contacts<'a>(&self, state: &'a Registered) -> Vec<Contact<'a>> {
        let mut peers = self.discovered_peers.lock().unwrap();
        let now = Instant::now();
        peers.retain(|(id, _, _, _), observation| {
            observation.expires > now && state.folders.contains_key(id)
        });
        let mut contacts = Vec::with_capacity(peers.len());
        for ((id, peer, address, utp), observation) in peers.iter() {
            let (id, folder) = state.folders.get_key_value(id).expect("discovered folder");
            let prefs = &state.persisted.folders[id].prefs;
            if !(if peer.is_some() {
                prefs.usetracker
            } else {
                prefs.searchdht && !self.is_self_endpoint(*address)
            }) || !folder.running()
            {
                continue;
            }
            contacts.push(Contact {
                id,
                host: KnownHost {
                    host: address.ip().to_string(),
                    port: address.port(),
                },
                folder,
                peer: *peer,
                utp_only: *utp,
                tracker_seen: peer.map(|_| observation.first_seen),
                standard_lan: false,
            });
        }
        contacts
    }
}

fn append_candidate_roster(
    statuses: &mut Vec<Value>,
    mut candidates: Vec<(Option<PeerId>, SocketAddr, i64)>,
) {
    let mut ids: BTreeSet<String> = statuses
        .iter()
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect();
    let mut addresses: BTreeSet<SocketAddr> = statuses
        .iter()
        .filter_map(|row| row["address"].as_str()?.parse().ok())
        .collect();
    addresses.extend(
        candidates
            .iter()
            .filter_map(|(peer, address, _)| peer.map(|_| *address)),
    );
    candidates.sort_by_key(|(peer, address, seen)| {
        (peer.is_none(), std::cmp::Reverse(*seen), *address, *peer)
    });
    for (peer, address, seen) in candidates {
        let id = if let Some(peer) = peer {
            hex::encode(peer)
        } else {
            if !addresses.insert(address) {
                continue;
            }
            format!("addr:{address}")
        };
        if ids.insert(id.clone()) {
            statuses.push(json!({"id": id, "name": null, "online": false, "transport": null, "address": address.to_string(), "lastseen": seen, "discovered": true}));
        }
    }
}

#[cfg(test)]
mod roster_tests {
    use super::*;

    #[test]
    fn candidate_roster_preserves_history_and_deduplicates_endpoints() {
        let existing: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let found: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let anonymous: SocketAddr = "[::1]:1002".parse().unwrap();
        let trusted =
            json!({"id": hex::encode([1;20]), "address": existing.to_string(), "online": true});
        let mut rows = vec![trusted.clone()];
        append_candidate_roster(
            &mut rows,
            vec![
                (Some([1; 20]), existing, 3),
                (None, existing, 4),
                (Some([2; 20]), found, 6),
                (Some([2; 20]), found, 5),
                (None, found, 7),
                (None, anonymous, 8),
            ],
        );
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], trusted);
        assert_eq!(rows[1]["id"], hex::encode([2; 20]));
        assert_eq!(rows[1]["lastseen"], 6);
        assert_eq!(rows[1]["online"], false);
        assert_eq!(rows[1]["discovered"], true);
        assert_eq!(rows[2]["id"], "addr:[::1]:1002");
    }
}
