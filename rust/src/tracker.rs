// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::bencode::{bytes, decode, dict, encode, frame, int, Value};
use crate::crypto::sha1;
use crate::hub_io::{keepalive, ConnectionBudget, Output};
use crate::udp_limits::ResponseBudget;
use crate::utp;
use crate::wire::{PeerId, Stream};

const MAX_PACKET: usize = 1024 * 1024;
const MAX_REQUEST: usize = 8 * 1024;
const MAX_PEERS: usize = 128;
const MAX_SHARES: usize = 4096;
const MAX_RECORDS: usize = 8192;
const MAX_RECORDS_PER_IP: usize = 512;
const MAX_LOCAL_ADDRESSES: usize = 16;
const MAX_SESSIONS: usize = 512;
const MAX_SESSIONS_PER_IP: usize = 64;
const DATAGRAM: &[u8] = b"RESSN\0";

pub(crate) fn canonical_address(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(mapped) => mapped
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::from((ip, mapped.port()))),
        _ => address,
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum Endpoint {
    Address(String),
    Alternate {
        addr: Option<String>,
        addr6: Option<String>,
    },
}

impl Endpoint {
    pub(crate) fn addresses(&self) -> impl Iterator<Item = &str> {
        match self {
            Self::Address(addr) => [Some(addr.as_str()), None],
            Self::Alternate { addr, addr6 } => [addr.as_deref(), addr6.as_deref()],
        }
        .into_iter()
        .flatten()
    }
}

pub(crate) fn score(key: &[u8], address: SocketAddr) -> [u8; 4] {
    sha1(&[key, &compact(address)])[..4]
        .try_into()
        .expect("SHA-1 prefix")
}

pub(crate) fn preferred<'a>(endpoints: &'a [Endpoint], share: &[u8]) -> Option<&'a Endpoint> {
    if endpoints.len() <= 1 {
        return endpoints.first();
    }
    endpoints
        .iter()
        .filter_map(|endpoint| {
            let address = endpoint.addresses().find_map(|host| {
                let mut resolved = host.to_socket_addrs().ok()?;
                if host.starts_with('[') {
                    resolved.find(SocketAddr::is_ipv6)
                } else {
                    resolved.find(SocketAddr::is_ipv4)
                }
            })?;
            Some((score(share, address), endpoint))
        })
        .min_by_key(|(score, _)| *score)
        .map(|(_, endpoint)| endpoint)
        .or_else(|| endpoints.first())
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct SyncConf {
    pub(crate) trackers: Option<Vec<Endpoint>>,
    pub(crate) relays: Option<Vec<Endpoint>>,
    pub(crate) dht_nodes: Option<Vec<Endpoint>>,
    pub(crate) refresh: Option<u64>,
}

impl SyncConf {
    pub(crate) fn fetch(source: &str) -> Result<Self> {
        let mut raw = Vec::new();
        if source.starts_with("http://") || source.starts_with("https://") {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .max_redirects(4)
                .proxy(None)
                .tls_config(
                    ureq::tls::TlsConfig::builder()
                        .provider(ureq::tls::TlsProvider::NativeTls)
                        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                        .build(),
                )
                .build()
                .into();
            let reply = agent
                .get(source)
                .header("Accept-Encoding", "identity")
                .call()?;
            reply
                .into_body()
                .into_reader()
                .take((MAX_PACKET + 1) as u64)
                .read_to_end(&mut raw)?;
        } else {
            File::open(source)?
                .take((MAX_PACKET + 1) as u64)
                .read_to_end(&mut raw)?;
        }
        ensure!(raw.len() <= MAX_PACKET, "sync.conf exceeds the size limit");
        Ok(serde_json::from_slice(&raw)?)
    }
}

pub(crate) fn connect(endpoint: &Endpoint) -> Result<TcpStream> {
    for address in endpoint.addresses() {
        if let Ok(addresses) = address.to_socket_addrs() {
            for address in addresses {
                if let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_secs(3)) {
                    stream.set_nodelay(true)?;
                    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
                    return Ok(stream);
                }
            }
        }
    }
    bail!("no service address is reachable")
}

pub(crate) fn compact(address: SocketAddr) -> Vec<u8> {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    [&ip[..], &address.port().to_be_bytes()].concat()
}

pub(crate) fn expand(bytes: &[u8], port: Option<u16>) -> Option<SocketAddr> {
    let address = match bytes.len() {
        4 | 6 => IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?),
        16 | 18 => IpAddr::from(<[u8; 16]>::try_from(&bytes[..16]).ok()?),
        _ => return None,
    };
    let port = port.or_else(|| match bytes.len() {
        6 | 18 => Some(u16::from_be_bytes(
            bytes[bytes.len() - 2..].try_into().ok()?,
        )),
        _ => None,
    })?;
    (!address.is_unspecified() && !address.is_multicast() && port != 0)
        .then_some(SocketAddr::new(address, port))
}

fn read(stream: &mut impl Read) -> Result<Option<Value>> {
    read_with_limit(stream, MAX_PACKET)
}

fn read_with_limit(stream: &mut impl Read, limit: usize) -> Result<Option<Value>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!(length <= limit, "oversized Tracker message");
    if length == 0 {
        return Ok(None);
    }
    let mut data = vec![0; length];
    stream.read_exact(&mut data)?;
    Ok(Some(decode(&data)?))
}

fn packet(message: &Value) -> Result<Vec<u8>> {
    let payload = frame(message)?;
    ensure!(payload.len() <= MAX_PACKET + 4, "oversized Tracker reply");
    Ok(payload)
}

fn write(stream: &mut impl Write, message: &Value) -> Result<()> {
    stream.write_all(&packet(message)?)?;
    Ok(())
}

pub(crate) struct Candidate {
    pub(crate) peer: PeerId,
    pub(crate) address: SocketAddr,
    pub(crate) utp: bool,
}

pub(crate) struct TrackerReply {
    pub(crate) candidates: Vec<Candidate>,
    pub(crate) external: Option<SocketAddr>,
}

pub(crate) struct Announcement {
    pub(crate) local: SocketAddr,
    pub(crate) external: Option<SocketAddr>,
    pub(crate) port: u16,
    pub(crate) udp: u16,
}

pub(crate) fn query(
    endpoint: &Endpoint,
    announcement: &Announcement,
    peer: PeerId,
    share: &[u8],
    udp: Option<&Arc<utp::Endpoint>>,
) -> Result<TrackerReply> {
    let mut request = dict([
        ("m", bytes(b"get_peers")),
        ("pv", int(2)),
        ("peer", bytes(peer)),
        ("share", bytes(share)),
        ("lp", int(announcement.port.into())),
        ("up", int(announcement.udp.into())),
    ]);
    if announcement.port != 0 && !announcement.local.ip().is_unspecified() {
        request.put("la", bytes(compact(announcement.local)));
    }
    if let Some(external) = announcement.external {
        request.put(
            "la_list",
            bytes(crate::bencode::encode(&Value::List(vec![bytes(compact(
                external,
            ))]))),
        );
    }
    let mut stream = if let Some(udp) = udp {
        let mut result = None;
        for address in endpoint
            .addresses()
            .filter_map(|text| text.to_socket_addrs().ok())
            .flatten()
            .take(8)
        {
            if let Ok(socket) = udp.connect(address) {
                let timeout = Some(Duration::from_secs(4));
                socket.set_read_timeout(timeout)?;
                socket.set_write_timeout(timeout)?;
                result = Some(Stream::Utp(socket, address));
                break;
            }
        }
        if let Some(stream) = result {
            stream
        } else {
            let packet = [DATAGRAM, &encode(&request)].concat();
            for address in endpoint
                .addresses()
                .filter_map(|host| host.to_socket_addrs().ok())
                .flatten()
                .take(8)
            {
                if let Ok(data) = udp.request(address, &packet) {
                    if let Some(data) = data.strip_prefix(DATAGRAM) {
                        let response = decode(data)?;
                        if response.data("m")? == b"peers" && response.data("share")? == share {
                            return peers(&response, peer);
                        }
                    }
                }
            }
            bail!("no UDP Tracker address is reachable");
        }
    } else {
        connect(endpoint)?.into()
    };
    write(&mut stream, &request)?;
    for _ in 0..16 {
        let Some(response) = read(&mut stream)? else {
            continue;
        };
        if response.data("m")? != b"peers" || response.data("share")? != share {
            continue;
        }
        return peers(&response, peer);
    }
    bail!("tracker sent no response for this share")
}

fn peers(response: &Value, peer: PeerId) -> Result<TrackerReply> {
    let mut endpoints = BTreeSet::new();
    for item in response.field("peers")?.list()?.iter().take(MAX_PEERS) {
        let Some(id) = item
            .data("p")
            .ok()
            .and_then(|data| PeerId::try_from(data).ok())
        else {
            continue;
        };
        if id == peer {
            continue;
        }
        // The compact external endpoint is an untrusted direct candidate;
        // it does not replace the advertised TCP/uTP lists or authenticate a peer.
        if let Some(address) = item
            .data("a")
            .ok()
            .filter(|raw| matches!(raw.len(), 6 | 18))
            .and_then(|raw| expand(raw, None))
            .map(canonical_address)
            .filter(|address| !address.ip().is_unspecified() && !address.ip().is_multicast())
        {
            endpoints.insert((id, address, false));
        }
        if let Some(address) = item.data("la").ok().and_then(|value| expand(value, None)) {
            endpoints.insert((id, address, false));
        }
        if let Some(list) = item.data("la_list").ok().and_then(|raw| decode(raw).ok()) {
            for address in list.list().unwrap_or_default().iter().take(32) {
                if let Some(address) = address.bytes().ok().and_then(|data| expand(data, None)) {
                    endpoints.insert((id, address, false));
                }
            }
        }
        if let Some(port) = item
            .num("lp")
            .ok()
            .and_then(|value| u16::try_from(value).ok())
        {
            if let Some(list) = item.get("tcp_list") {
                for address in list.list().unwrap_or_default().iter().take(32) {
                    if let Some(address) = address
                        .bytes()
                        .ok()
                        .and_then(|data| expand(data, Some(port)))
                    {
                        endpoints.insert((id, address, false));
                    }
                }
            }
        }
        if let Some(list) = item.get("utp_list") {
            let local = item
                .num("up")
                .ok()
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0);
            for address in list.list().unwrap_or_default().iter().take(32) {
                if let Some(address) = address.bytes().ok().and_then(|raw| expand(raw, None)) {
                    endpoints.insert((id, address, true));
                    if let Some(port) = local.filter(|_| address.is_ipv4()) {
                        endpoints.insert((id, SocketAddr::new(address.ip(), port), true));
                    }
                }
            }
        }
    }
    Ok(TrackerReply {
        external: response.data("ea").ok().and_then(|raw| expand(raw, None)),
        candidates: endpoints
            .into_iter()
            .map(|(peer, address, utp)| Candidate { peer, address, utp })
            .collect(),
    })
}

struct Peer {
    last_seen: Instant,
    ip: IpAddr,
    data: Value,
    writer: Weak<Output>,
}

#[derive(Default)]
struct Registry {
    shares: BTreeMap<Vec<u8>, BTreeMap<PeerId, Peer>>,
    totals: BTreeMap<IpAddr, usize>,
    record_count: usize,
    last_pruned: Option<Instant>,
}

impl Registry {
    fn decrease(&mut self, ip: IpAddr) {
        self.record_count -= 1;
        let count = self
            .totals
            .get_mut(&ip)
            .expect("tracker registration quota is tracked");
        *count -= 1;
        if *count == 0 {
            self.totals.remove(&ip);
        }
    }

    fn prune(&mut self, share: &[u8], now: Instant, ttl: Duration) {
        let mut expired = Vec::new();
        let mut retain = |_: &PeerId, peer: &mut Peer| {
            if now.duration_since(peer.last_seen) <= ttl {
                return true;
            }
            expired.push(peer.ip);
            false
        };
        let sweep = self
            .last_pruned
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1));
        if sweep {
            self.shares.retain(|_, peers| {
                peers.retain(&mut retain);
                !peers.is_empty()
            });
            self.last_pruned = Some(now);
        } else if let Some(bucket) = self.shares.get_mut(share) {
            bucket.retain(&mut retain);
            if bucket.is_empty() {
                self.shares.remove(share);
            }
        }
        for ip in expired {
            self.decrease(ip);
        }
    }

    fn insert(
        &mut self,
        share: &[u8],
        peer: PeerId,
        mut entry: Peer,
        datagram: bool,
    ) -> Result<bool> {
        let bucket = self.shares.get(share);
        let prior = bucket.and_then(|peers| peers.get(&peer));
        let prior_ip = prior.map(|record| record.ip);
        ensure!(
            permits_registration(prior_ip, entry.ip, datagram),
            "tracker datagram cannot move an active registration"
        );
        ensure!(
            prior.is_some() || self.record_count < MAX_RECORDS,
            "too many tracker records"
        );
        ensure!(
            bucket.is_some() || self.shares.len() < MAX_SHARES,
            "too many tracker shares"
        );
        ensure!(
            prior.is_some() || bucket.is_none_or(|peers| peers.len() < MAX_PEERS),
            "too many tracker peers"
        );
        let ip = entry.ip;
        if prior_ip != Some(ip) {
            ensure!(
                self.totals.get(&ip).copied().unwrap_or_default() < MAX_RECORDS_PER_IP,
                "too many tracker records for this address"
            );
        }
        let changed = prior.is_none_or(|record| record.data != entry.data);
        if entry.writer.strong_count() == 0 && prior_ip == Some(ip) {
            entry.writer = prior.unwrap().writer.clone();
        }
        if prior_ip != Some(ip) {
            if let Some(old_ip) = prior_ip {
                self.decrease(old_ip);
            }
            self.record_count += 1;
            *self.totals.entry(ip).or_default() += 1;
        }
        self.shares
            .entry(share.to_vec())
            .or_default()
            .insert(peer, entry);
        Ok(changed)
    }
}

// A raw datagram cannot establish reachability at a new source address.
fn permits_registration(prior: Option<IpAddr>, incoming: IpAddr, datagram: bool) -> bool {
    !datagram || prior.is_none_or(|address| address == incoming)
}

type Peers = Mutex<Registry>;

fn normalized_addresses(request: &Value, entry: &mut Value) {
    let compact = |data: &[u8]| matches!(data.len(), 4 | 6 | 16 | 18);
    if let Ok(data) = request.data("la") {
        if compact(data) {
            entry.put("la", bytes(data));
        }
    }
    if let Ok(raw) = request.data("la_list") {
        if raw.len() <= MAX_LOCAL_ADDRESSES * 22 + 2 {
            if let Ok(value) = decode(raw) {
                if let Ok(items) = value.list() {
                    if items.len() <= MAX_LOCAL_ADDRESSES
                        && items.iter().all(|item| item.bytes().is_ok_and(compact))
                    {
                        entry.put("la_list", bytes(encode(&value)));
                    }
                }
            }
        }
    }
}

fn datagram_response_limit(request_bytes: usize) -> usize {
    request_bytes.saturating_mul(4).min(4096)
}

fn datagram_reply(mut reply: Value, limit: usize) -> Option<Vec<u8>> {
    let peers = match &mut reply {
        Value::Dict(fields) => fields.insert(b"peers".to_vec(), Value::List(Vec::new()))?,
        _ => return None,
    };
    let mut size = DATAGRAM.len() + encode(&reply).len();
    if size > limit {
        return None;
    }
    let mut selected = Vec::new();
    if let Value::List(peers) = peers {
        for entry in peers {
            let extra = encode(&entry).len();
            if size + extra <= limit {
                selected.push(entry);
                size += extra;
            }
        }
    }
    reply.put("peers", Value::List(selected));
    Some([DATAGRAM, &encode(&reply)].concat())
}

#[cfg(unix)]
pub(crate) fn serve(listener: TcpListener, ttl: Duration, udp: bool) -> Result<()> {
    let endpoint = udp
        .then(|| utp::Endpoint::bind(listener.local_addr()?))
        .transpose()?;
    serve_with_endpoint(listener, ttl, endpoint)
}

pub(crate) fn serve_with_endpoint(
    listener: TcpListener,
    ttl: Duration,
    endpoint: Option<Arc<utp::Endpoint>>,
) -> Result<()> {
    let peers = Arc::new(Peers::default());
    let sessions = Arc::new(ConnectionBudget::default());
    let weak = Arc::downgrade(&peers);
    thread::spawn(move || {
        while let Some(peers) = weak.upgrade() {
            peers.lock().unwrap().prune(&[], Instant::now(), ttl);
            drop(peers);
            thread::sleep(Duration::from_secs(1));
        }
    });
    if let Some(endpoint) = endpoint {
        let peers = Arc::clone(&peers);
        let sessions = Arc::clone(&sessions);
        let raw = Arc::clone(&peers);
        thread::spawn(move || {
            let responses = Mutex::new(ResponseBudget::default());
            let datagram: utp::DatagramHandler = Arc::new(move |data, remote| {
                if data.len() > MAX_REQUEST {
                    return None;
                }
                let message = data.strip_prefix(DATAGRAM)?;
                let remote = canonical_address(remote);
                if !responses.lock().unwrap().allow(remote.ip()) {
                    return None;
                }
                let request = decode(message).ok()?;
                if request.data("m").ok()? != b"get_peers" {
                    return None;
                }
                let (reply, _, _) =
                    announce(&request, remote, &raw, ttl, true, Weak::new()).ok()?;
                datagram_reply(reply, datagram_response_limit(data.len()))
            });
            let _ = endpoint.run(
                Some(Arc::new(move |stream, remote| {
                    let remote = canonical_address(remote);
                    if let Some(_permit) =
                        sessions.acquire(remote.ip(), MAX_SESSIONS, MAX_SESSIONS_PER_IP)
                    {
                        let timeout = Some(Duration::from_secs(75));
                        if stream
                            .set_read_timeout(timeout)
                            .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(5))))
                            .is_ok()
                        {
                            if let Ok(writer) = stream.try_clone() {
                                let _ = serve_connection(
                                    Stream::Utp(stream, remote),
                                    Stream::Utp(writer, remote),
                                    remote,
                                    &peers,
                                    ttl,
                                    true,
                                );
                            }
                        }
                    }
                })),
                Some(datagram),
            );
        });
    }
    for stream in listener.incoming() {
        let stream = stream?;
        let remote = canonical_address(stream.peer_addr()?);
        let Some(permit) = sessions.acquire(remote.ip(), MAX_SESSIONS, MAX_SESSIONS_PER_IP) else {
            continue;
        };
        let peers = Arc::clone(&peers);
        thread::spawn(move || {
            let _permit = permit;
            let _ = serve_tcp(stream, remote, &peers, ttl);
        });
    }
    Ok(())
}

fn serve_tcp(stream: TcpStream, remote: SocketAddr, shares: &Peers, ttl: Duration) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(75)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    keepalive(&stream);
    let writer = stream.try_clone()?.into();
    serve_connection(stream.into(), writer, remote, shares, ttl, false)
}

fn serve_connection(
    mut stream: Stream,
    writer: Stream,
    remote: SocketAddr,
    shares: &Peers,
    ttl: Duration,
    udp: bool,
) -> Result<()> {
    let writer = Output::start(writer, 32)?;
    let outcome = (|| loop {
        let Some(request) = read_with_limit(&mut stream, MAX_REQUEST)? else {
            continue;
        };
        if request.data("m")? != b"get_peers" {
            continue;
        }
        let (reply, push, pushes) =
            announce(&request, remote, shares, ttl, udp, Arc::downgrade(&writer))?;
        ensure!(writer.send(packet(&reply)?), "Tracker output is closed");
        push_to(&push, pushes, &writer)?;
    })();
    writer.close();
    outcome
}

fn push_to(push: &Value, targets: Vec<Arc<Output>>, sender: &Arc<Output>) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    let data = packet(push)?;
    for target in targets {
        if !Arc::ptr_eq(&target, sender) {
            target.send(data.clone());
        }
    }
    Ok(())
}

fn announce(
    request: &Value,
    remote: SocketAddr,
    shares: &Peers,
    ttl: Duration,
    udp: bool,
    writer: Weak<Output>,
) -> Result<(Value, Value, Vec<Arc<Output>>)> {
    let peer = PeerId::try_from(request.data("peer")?).context("invalid tracker peer ID")?;
    let share = request.data("share")?;
    ensure!(matches!(share.len(), 20 | 32), "invalid tracker share ID");
    let port = u16::try_from(request.number_or("lp", 0)?)?;
    let mut entry = dict([("p", bytes(peer)), ("lp", int(port.into()))]);
    if port > 0 {
        entry.put(
            "tcp_list",
            Value::List(vec![bytes(compact(SocketAddr::new(remote.ip(), port)))]),
        );
    }
    let utp_port = u16::try_from(request.number_or("up", 0)?)?;
    if utp_port != 0 {
        entry.put("up", int(utp_port.into()));
    }
    let observed = if udp { remote.port() } else { utp_port };
    if observed != 0 {
        entry.put(
            "utp_list",
            Value::List(vec![bytes(compact(SocketAddr::new(remote.ip(), observed)))]),
        );
    }
    normalized_addresses(request, &mut entry);
    let allow_push = writer.strong_count() != 0;
    let (others, pushes) = {
        let mut shares = shares.lock().unwrap();
        let now = Instant::now();
        shares.prune(share, now, ttl);
        let changed = shares.insert(
            share,
            peer,
            Peer {
                last_seen: now,
                ip: remote.ip(),
                data: entry.clone(),
                writer,
            },
            udp,
        )?;
        let peers = shares.shares[share].iter().filter(|(id, _)| **id != peer);
        let others = peers
            .clone()
            .map(|(_, item)| item.data.clone())
            .collect::<Vec<_>>();
        let pushes = if changed && allow_push {
            peers
                .filter_map(|(_, item)| item.writer.upgrade())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        (others, pushes)
    };
    let reply = dict([
        ("m", bytes(b"peers")),
        ("share", bytes(share)),
        ("ea", bytes(compact(remote))),
        ("peers", Value::List(others)),
    ]);
    let push = dict([
        ("m", bytes(b"peers")),
        ("share", bytes(share)),
        ("peers", Value::List(vec![entry])),
    ]);
    Ok((reply, push, pushes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_budget_has_a_ceiling_but_no_floor() {
        assert_eq!(datagram_response_limit(0), 0);
        assert_eq!(datagram_response_limit(100), 400);
        assert_eq!(datagram_response_limit(2048), 4096);
        assert_eq!(datagram_response_limit(usize::MAX), 4096);
    }

    #[test]
    fn tracker_address_change_policy_distinguishes_streams() {
        let first = "192.0.2.1".parse().unwrap();
        let second = "192.0.2.2".parse().unwrap();
        assert!(permits_registration(None, first, true));
        assert!(permits_registration(Some(first), first, true));
        assert!(!permits_registration(Some(first), second, true));
        assert!(permits_registration(Some(first), second, false));
    }

    #[test]
    fn datagram_budget_selects_whole_encoded_peer_records() {
        let peers = (1..=8)
            .map(|i| dict([("p", bytes([i; 20]))]))
            .collect::<Vec<_>>();
        let reply = dict([("m", bytes(b"peers")), ("peers", Value::List(peers))]);
        let packet = datagram_reply(reply, 90).unwrap();
        assert!(packet.len() <= 90);
        let decoded = decode(&packet[DATAGRAM.len()..]).unwrap();
        let selected = decoded.field("peers").unwrap().list().unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].data("p").unwrap(), [1; 20]);
    }

    #[test]
    fn compact_external_candidates_are_validated_and_deduplicated() {
        let id = [3; 20];
        let ipv4 = compact("192.0.2.10:4321".parse().unwrap());
        let ipv6 = compact("[2001:db8::1]:4322".parse().unwrap());
        let reply = dict([(
            "peers",
            Value::List(vec![
                dict([("p", bytes(id)), ("a", bytes(&ipv4)), ("la", bytes(&ipv4))]),
                dict([("p", bytes(id)), ("a", bytes(&ipv6))]),
                dict([("p", bytes(id)), ("a", bytes([192, 0, 2, 1]))]),
                dict([("p", bytes(id)), ("a", bytes([192, 0, 2, 1, 0, 0]))]),
                dict([("p", bytes(id)), ("a", bytes([224, 0, 0, 1, 1, 1]))]),
                dict([("p", bytes(id)), ("a", bytes([0, 0, 0, 0, 1, 1]))]),
                dict([("p", bytes([1; 20])), ("a", bytes(&ipv4))]),
            ]),
        )]);
        let actual = peers(&reply, [1; 20]).unwrap().candidates;
        assert_eq!(actual.len(), 2);
        assert!(actual.iter().all(|peer| peer.peer == id && !peer.utp));
        assert!(actual
            .iter()
            .any(|peer| peer.address == "192.0.2.10:4321".parse().unwrap()));
        assert!(actual
            .iter()
            .any(|peer| peer.address == "[2001:db8::1]:4322".parse().unwrap()));
    }

    #[test]
    fn normalized_local_addresses_keep_compact_lists() {
        let address = compact("127.0.0.1:4321".parse().unwrap());
        let list = encode(&Value::List(vec![bytes(&address)]));
        let request = dict([("la", bytes(&address)), ("la_list", bytes(&list))]);
        let mut entry = dict([]);
        normalized_addresses(&request, &mut entry);
        assert_eq!(entry.data("la").unwrap(), address);
        assert_eq!(entry.data("la_list").unwrap(), list);
    }

    #[test]
    fn invalid_local_addresses_are_dropped() {
        let oversized = vec![7; 64];
        let too_many = encode(&Value::List(
            (0..MAX_LOCAL_ADDRESSES + 1)
                .map(|_| bytes(compact("127.0.0.1:4321".parse().unwrap())))
                .collect(),
        ));
        let mixed = encode(&Value::List(vec![
            bytes(compact("127.0.0.1:4321".parse().unwrap())),
            bytes([1, 2, 3]),
        ]));
        let mut entry = dict([]);
        normalized_addresses(
            &dict([("la", bytes(&oversized)), ("la_list", bytes(&too_many))]),
            &mut entry,
        );
        assert!(entry.data("la").is_err());
        assert!(entry.data("la_list").is_err());
        normalized_addresses(&dict([("la_list", bytes(&mixed))]), &mut entry);
        assert!(entry.data("la_list").is_err());
        for length in [4, 6, 16, 18] {
            let mut entry = dict([]);
            normalized_addresses(&dict([("la", bytes(vec![1; length]))]), &mut entry);
            assert_eq!(entry.data("la").unwrap().len(), length);
        }
        let mut entry = dict([]);
        normalized_addresses(&dict([("la", bytes([1, 2, 3, 4, 5]))]), &mut entry);
        assert!(entry.data("la").is_err());
    }

    #[test]
    fn datagram_reply_stays_within_budget_for_many_large_peers() {
        let address = compact("192.0.2.10:4321".parse().unwrap());
        let list = encode(&Value::List(
            (0..MAX_LOCAL_ADDRESSES)
                .map(|i| {
                    bytes(compact(std::net::SocketAddr::from((
                        [192, 0, 2, 10],
                        4000 + i as u16,
                    ))))
                })
                .collect(),
        ));
        let peers = (1..=MAX_PEERS)
            .map(|i| {
                dict([
                    ("p", bytes([i as u8; 20])),
                    ("la", bytes(&address)),
                    ("la_list", bytes(&list)),
                ])
            })
            .collect::<Vec<_>>();
        let reply = dict([
            ("m", bytes(b"peers")),
            ("share", bytes([9; 20])),
            ("peers", Value::List(peers)),
        ]);
        let started = Instant::now();
        let packet = datagram_reply(reply, 4096).unwrap();
        assert!(started.elapsed() < Duration::from_millis(200));
        assert!(packet.len() <= 4096);
        let decoded = decode(&packet[DATAGRAM.len()..]).unwrap();
        let selected = decoded.field("peers").unwrap().list().unwrap();
        assert!(!selected.is_empty());
        assert!(selected.len() < MAX_PEERS);
        assert!(selected
            .iter()
            .all(|peer| peer.data("la_list").unwrap() == list));
    }

    #[test]
    fn registry_prune_drops_stale_shares() {
        let mut registry = Registry::default();
        let share = vec![1; 20];
        registry
            .insert(
                &share,
                [2; 20],
                Peer {
                    last_seen: Instant::now() - Duration::from_secs(5),
                    ip: "127.0.0.1".parse().unwrap(),
                    data: dict([]),
                    writer: Weak::new(),
                },
                false,
            )
            .unwrap();
        registry.prune(&share, Instant::now(), Duration::from_secs(1));
        assert!(registry.shares.is_empty());
        assert_eq!(registry.record_count, 0);
    }

    fn start_tracker(udp: bool) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let _ = serve(listener, Duration::from_secs(2), udp);
        });
        thread::sleep(Duration::from_millis(50));
        addr
    }

    fn tracker_query(addr: std::net::SocketAddr, request: &Value) -> Value {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write(&mut stream, request).unwrap();
        read(&mut stream).unwrap().unwrap()
    }

    #[test]
    fn tracker_rejects_invalid_local_addresses_on_the_wire() {
        let addr = start_tracker(false);
        let share = [3; 20];
        let first = dict([
            ("m", bytes(b"get_peers")),
            ("peer", bytes([1; 20])),
            ("share", bytes(share)),
            ("lp", int(4000)),
            ("la", bytes(vec![9; 40])),
            (
                "la_list",
                bytes(encode(&Value::List(vec![bytes(vec![8; 30])]))),
            ),
        ]);
        let reply = tracker_query(addr, &first);
        assert!(reply.field("peers").unwrap().list().unwrap().is_empty());
        let second = dict([
            ("m", bytes(b"get_peers")),
            ("peer", bytes([2; 20])),
            ("share", bytes(share)),
            ("lp", int(4001)),
        ]);
        let reply = tracker_query(addr, &second);
        let peers = reply.field("peers").unwrap().list().unwrap();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].data("la").is_err());
        assert!(peers[0].data("la_list").is_err());
        assert!(packet(&reply).unwrap().len() <= MAX_PACKET + 4);
    }
}
