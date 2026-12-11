// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc, Arc,
};
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::bencode::{bytes, decode, dict, encode, int, Value};
use crate::crypto::{random, sha1};
use crate::tracker::{canonical_address, compact, expand};
use crate::utp::DatagramHandler;
use crate::wire::PeerId;

type InfoHash = [u8; 20];
const MAX_NODES: usize = 1024;
const MAX_HASHES: usize = 4096;
const MAX_PENDING: usize = 512;
const TOKEN_EPOCH: Duration = Duration::from_secs(300);
const RECEIVE_TIMEOUT: Duration = Duration::from_millis(200);

pub(crate) struct Dht {
    socket: UdpSocket,
    datagrams: Option<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    address: SocketAddr,
    node: PeerId,
    bootstrap: Vec<SocketAddr>,
    interval: Duration,
    ttl: Duration,
    query_timeout: Duration,
    count: Arc<AtomicUsize>,
    routing: BTreeMap<SocketAddr, (PeerId, Instant)>,
    peers: BTreeMap<InfoHash, BTreeMap<SocketAddr, Instant>>,
    pending: HashMap<[u8; 8], Pending>,
    lookups: HashMap<InfoHash, Lookup>,
    token: [u8; 32],
    previous_token: [u8; 32],
    rotated: Instant,
    persistence: Option<Persistence>,
}

#[derive(Deserialize, Serialize)]
struct Snapshot {
    node: PeerId,
    routing: BTreeMap<SocketAddr, PeerId>,
}

struct Persistence {
    file: PathBuf,
    saved: BTreeMap<SocketAddr, PeerId>,
    next: Instant,
}

struct Pending {
    remote: SocketAddr,
    info: InfoHash,
    sent: Instant,
}

struct Lookup {
    touched: Instant,
    visited: BTreeSet<SocketAddr>,
}

impl Dht {
    pub(crate) fn new(
        socket: UdpSocket,
        node: PeerId,
        bootstrap: &[String],
        interval: Duration,
        ttl: Duration,
        query_timeout: Duration,
    ) -> Result<Self> {
        let address = socket.local_addr()?;
        let mut peers = BTreeSet::new();
        for seed in bootstrap.iter().take(256) {
            if let Ok(addresses) = seed.to_socket_addrs() {
                peers.extend(
                    addresses
                        .map(canonical_address)
                        .filter(|addr| supported(address, *addr)),
                );
            }
        }
        Ok(Self {
            socket,
            datagrams: None,
            address,
            node,
            bootstrap: peers.into_iter().collect(),
            interval,
            ttl,
            query_timeout,
            count: Arc::new(AtomicUsize::new(0)),
            routing: BTreeMap::new(),
            peers: BTreeMap::new(),
            pending: HashMap::new(),
            lookups: HashMap::new(),
            token: random(),
            previous_token: random(),
            rotated: Instant::now(),
            persistence: None,
        })
    }

    pub(crate) fn persistent(mut self, file: PathBuf) -> Result<Self> {
        let cache = fs::read(&file)
            .ok()
            .and_then(|data| serde_json::from_slice::<Snapshot>(&data).ok());
        let now = Instant::now();
        let routing = if let Some(cache) = cache {
            self.node = cache.node;
            cache
                .routing
                .into_iter()
                .filter(|(address, id)| supported(self.address, *address) && *id != self.node)
                .take(MAX_NODES)
                .collect()
        } else {
            crate::folder::save(
                &file,
                &serde_json::to_vec(&Snapshot {
                    node: self.node,
                    routing: BTreeMap::new(),
                })?,
            )?;
            BTreeMap::new()
        };
        self.routing = routing
            .iter()
            .map(|(&address, &peer)| (address, (peer, now)))
            .collect();
        self.count.store(routing.len(), Ordering::Relaxed);
        self.persistence = Some(Persistence {
            file,
            saved: routing,
            next: now,
        });
        Ok(self)
    }

    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn share_socket(&mut self) -> DatagramHandler {
        let (sender, receiver) = mpsc::sync_channel(128);
        self.datagrams = Some(receiver);
        Arc::new(move |packet, remote| {
            if packet.first() == Some(&b'd') {
                let _ = sender.try_send((packet.to_vec(), remote));
            }
            None
        })
    }

    pub(crate) fn size(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.count)
    }

    pub(crate) fn run(
        mut self,
        announcement: impl Fn() -> (u16, bool),
        shares: impl Fn() -> BTreeSet<InfoHash>,
        configured_seeds: impl Fn() -> Vec<SocketAddr>,
        discovered: impl Fn(InfoHash, SocketAddr),
    ) -> Result<()> {
        let mut packet = [0; 4096];
        if self.datagrams.is_none() {
            self.socket.set_read_timeout(Some(RECEIVE_TIMEOUT))?;
        }
        let mut check = Instant::now();
        let mut active = BTreeSet::new();
        let mut seeds = Vec::new();
        loop {
            if Instant::now() >= check {
                active = shares();
                let mut current = configured_seeds();
                current.retain(|address| supported(self.address, *address));
                if seeds != current {
                    self.lookups.clear();
                    seeds = current;
                }
                self.tick(&active, &seeds);
                self.persist_routing();
                check = Instant::now() + Duration::from_millis(500);
            }
            let received = if let Some(datagrams) = &self.datagrams {
                match datagrams.recv_timeout(RECEIVE_TIMEOUT) {
                    Ok((data, address)) => {
                        packet[..data.len()].copy_from_slice(&data);
                        Ok((data.len(), address))
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            } else {
                self.socket.recv_from(&mut packet)
            };
            let (length, address) = match received {
                Ok(packet) => packet,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error.into()),
            };
            let address = canonical_address(address);
            let Ok(data) = decode(&packet[..length]) else {
                continue;
            };
            match data.data("y") {
                Ok(b"q") => {
                    let _ = self.request(address, &data, &active, &discovered);
                }
                Ok(b"r") => {
                    let _ = self.response(address, &data, &active, announcement(), &discovered);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn persist_routing(&mut self) {
        let Some(persistence) = self
            .persistence
            .as_mut()
            .filter(|cache| Instant::now() >= cache.next)
        else {
            return;
        };
        let routing = self
            .routing
            .iter()
            .map(|(&address, &(peer, _))| (address, peer))
            .collect();
        if persistence.saved != routing {
            let snapshot = Snapshot {
                node: self.node,
                routing,
            };
            if serde_json::to_vec(&snapshot)
                .is_ok_and(|data| crate::folder::save(&persistence.file, &data).is_ok())
            {
                persistence.saved = snapshot.routing;
                persistence.next = Instant::now() + Duration::from_secs(10);
            }
        }
    }

    fn tick(&mut self, active: &BTreeSet<InfoHash>, seeds: &[SocketAddr]) {
        let now = Instant::now();
        if now.duration_since(self.rotated) >= TOKEN_EPOCH {
            self.previous_token = std::mem::replace(&mut self.token, random());
            self.rotated = now;
        }
        self.pending
            .retain(|_, query| now.duration_since(query.sent) < self.query_timeout);
        self.routing
            .retain(|_, (_, seen)| now.duration_since(*seen) < self.ttl);
        self.count.store(self.routing.len(), Ordering::Relaxed);
        self.peers.retain(|_, peers| {
            peers.retain(|_, seen| now.duration_since(*seen) < self.ttl);
            !peers.is_empty()
        });
        self.lookups.retain(|hash, _| active.contains(hash));
        for &hash in active {
            if self
                .lookups
                .get(&hash)
                .is_some_and(|lookup| now.duration_since(lookup.touched) < self.interval)
            {
                continue;
            }
            self.lookups.insert(
                hash,
                Lookup {
                    touched: now,
                    visited: BTreeSet::new(),
                },
            );
            let mut closest: Vec<_> = self
                .routing
                .iter()
                .map(|(&addr, &(id, _))| (distance(id, hash), addr))
                .collect();
            closest.sort_unstable();
            let nodes: Vec<_> = self
                .bootstrap
                .iter()
                .copied()
                .chain(seeds.iter().copied())
                .take(8)
                .chain(closest.into_iter().map(|(_, address)| address).take(8))
                .collect();
            for address in nodes {
                self.lookup(hash, address);
            }
        }
    }

    fn send(&self, addr: SocketAddr, message: &Value) -> Result<()> {
        let data = encode(message);
        ensure!(data.len() <= 4096, "oversized DHT datagram");
        self.socket.send_to(&data, addr)?;
        Ok(())
    }

    fn command(&self, addr: SocketAddr, tx: &[u8], name: &str, mut args: Value) -> Result<()> {
        args.put("id", bytes(self.node));
        self.send(
            addr,
            &dict([
                ("t", bytes(tx)),
                ("y", bytes(b"q")),
                ("q", bytes(name)),
                ("a", args),
            ]),
        )
    }

    fn lookup(&mut self, hash: InfoHash, addr: SocketAddr) {
        if !supported(self.address, addr) {
            return;
        }
        let Some(lookup) = self.lookups.get_mut(&hash) else {
            return;
        };
        if self.pending.len() >= MAX_PENDING
            || lookup.visited.len() >= 64
            || !lookup.visited.insert(addr)
        {
            return;
        }
        let tx = random::<8>();
        if self
            .command(
                addr,
                &tx,
                "get_peers",
                dict([
                    ("info_hash", bytes(hash)),
                    ("want", Value::List(vec![bytes(b"n4"), bytes(b"n6")])),
                ]),
            )
            .is_ok()
        {
            self.pending.insert(
                tx,
                Pending {
                    remote: addr,
                    info: hash,
                    sent: Instant::now(),
                },
            );
        }
    }

    fn know(&mut self, address: SocketAddr, id: PeerId) {
        if id != self.node
            && !address.ip().is_unspecified()
            && !address.ip().is_multicast()
            && (self.routing.len() < MAX_NODES || self.routing.contains_key(&address))
        {
            self.routing.insert(address, (id, Instant::now()));
        }
    }

    fn closest(&self, target: PeerId, ipv4: bool) -> Vec<u8> {
        let mut nodes: Vec<_> = self
            .routing
            .iter()
            .filter(|(address, _)| address.is_ipv4() == ipv4)
            .map(|(&addr, &(node, _))| (distance(node, target), node, addr))
            .collect();
        nodes.sort_unstable();
        nodes
            .into_iter()
            .take(8)
            .flat_map(|(_, id, addr)| [id.as_slice(), &compact(addr)].concat())
            .collect()
    }

    fn request(
        &mut self,
        address: SocketAddr,
        data: &Value,
        active: &BTreeSet<InfoHash>,
        discovered: &impl Fn(InfoHash, SocketAddr),
    ) -> Result<()> {
        let tx = data.data("t")?;
        ensure!(!tx.is_empty() && tx.len() <= 32, "invalid DHT transaction");
        let args = data.field("a")?;
        self.know(address, args.data("id")?.try_into()?);
        let mut result = dict([("id", bytes(self.node))]);
        match data.data("q")? {
            b"ping" => {}
            b"find_node" | b"get_peers" => {
                let is_lookup = data.data("q")? == b"get_peers";
                let target: PeerId = args
                    .data(if is_lookup { "info_hash" } else { "target" })?
                    .try_into()?;
                let want = args
                    .get("want")
                    .and_then(|want| want.list().ok())
                    .unwrap_or_default();
                for (family, ix, enabled) in [(b"n4", "nodes", true), (b"n6", "nodes6", false)] {
                    let requested = if want.is_empty() {
                        address.is_ipv4() == enabled
                    } else {
                        want.iter()
                            .any(|family_option| family_option.bytes().ok() == Some(family))
                    };
                    if requested {
                        result.put(ix, bytes(self.closest(target, enabled)));
                    }
                }
                if is_lookup {
                    result.put("token", bytes(token(&self.token, address)));
                    if let Some(peers) = self.peers.get(&target) {
                        let peers: Vec<_> = peers
                            .keys()
                            .take(32)
                            .map(|&addr| bytes(compact(addr)))
                            .collect();
                        if !peers.is_empty() {
                            result.put("values", Value::List(peers));
                        }
                    }
                }
            }
            b"announce_peer" => {
                let hash: InfoHash = args.data("info_hash")?.try_into()?;
                let supplied = args.data("token")?;
                if !bool::from(supplied.ct_eq(&token(&self.token, address)))
                    && !bool::from(supplied.ct_eq(&token(&self.previous_token, address)))
                {
                    return self.send(
                        address,
                        &dict([
                            ("t", bytes(tx)),
                            ("y", bytes(b"e")),
                            (
                                "e",
                                Value::List(vec![int(203), bytes(b"Invalid announce token")]),
                            ),
                        ]),
                    );
                }
                let port = if args.number_or("implied_port", 0)? == 1 {
                    address.port()
                } else {
                    args.num("port")?.try_into()?
                };
                ensure!(port != 0, "invalid announced TCP port");
                let peer = SocketAddr::new(address.ip(), port);
                if self.peers.len() < MAX_HASHES || self.peers.contains_key(&hash) {
                    let peers = self.peers.entry(hash).or_default();
                    if peers.len() < 64 || peers.contains_key(&peer) {
                        peers.insert(peer, Instant::now());
                    }
                }
                if active.contains(&hash) {
                    discovered(hash, peer);
                }
            }
            _ => {
                return self.send(
                    address,
                    &dict([
                        ("t", bytes(tx)),
                        ("y", bytes(b"e")),
                        (
                            "e",
                            Value::List(vec![int(204), bytes(b"Unknown DHT method")]),
                        ),
                    ]),
                )
            }
        }
        self.send(
            address,
            &dict([("t", bytes(tx)), ("y", bytes(b"r")), ("r", result)]),
        )
    }

    fn response(
        &mut self,
        address: SocketAddr,
        data: &Value,
        active: &BTreeSet<InfoHash>,
        (port, implied): (u16, bool),
        discovered: &impl Fn(InfoHash, SocketAddr),
    ) -> Result<()> {
        let ticket: [u8; 8] = data.data("t")?.try_into()?;
        let Some(pending) = self
            .pending
            .get(&ticket)
            .filter(|pending| pending.remote == address)
        else {
            return Ok(());
        };
        let info = pending.info;
        let response = data.field("r")?;
        self.know(address, response.data("id")?.try_into()?);
        self.pending.remove(&ticket);
        if !active.contains(&info) {
            return Ok(());
        }
        if let Some(values) = response.get("values").or_else(|| response.get("values6")) {
            for compact in values.list()?.iter().take(64) {
                if let Some(peer) = expand(compact.bytes()?, None) {
                    discovered(info, peer);
                }
            }
        }
        if let Some(token) = response.get("token") {
            let token = token.bytes()?;
            if port > 0 && token.len() <= 64 {
                self.command(
                    address,
                    &random::<8>(),
                    "announce_peer",
                    dict([
                        ("info_hash", bytes(info)),
                        ("port", int(port.into())),
                        ("token", bytes(token)),
                        ("implied_port", int(usize::from(implied))),
                    ]),
                )?;
            }
        }
        for (field, length) in [("nodes", 26), ("nodes6", 38)] {
            if let Some(nodes) = response.get(field) {
                for entry in nodes.bytes()?.chunks_exact(length).take(16) {
                    if let Some(address) = expand(&entry[20..], None) {
                        self.lookup(info, address);
                    }
                }
            }
        }
        Ok(())
    }
}

fn supported(local: SocketAddr, remote: SocketAddr) -> bool {
    local.is_ipv4() == remote.is_ipv4() || local.is_ipv6() && local.ip().is_unspecified()
}

fn token(key: &[u8; 32], addr: SocketAddr) -> [u8; 20] {
    let bytes = compact(SocketAddr::new(addr.ip(), 0));
    sha1(&[key, &bytes])
}

fn distance(a: PeerId, b: PeerId) -> PeerId {
    std::array::from_fn(|index| a[index] ^ b[index])
}
