// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, Weak,
};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::bencode::{bytes, decode, dict, encode, frame, int, Value};
use crate::crypto::sha1;
use crate::udp_limits::ResponseBudget;
use crate::utp;
use crate::wire::{PeerId, Stream};

const MAX_PACKET: usize = 1024 * 1024;
const MAX_PEERS: usize = 128;
const MAX_SHARES: usize = 4096;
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
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!(length <= MAX_PACKET, "oversized Tracker message");
    if length == 0 {
        return Ok(None);
    }
    let mut data = vec![0; length];
    stream.read_exact(&mut data)?;
    Ok(Some(decode(&data)?))
}

fn write(stream: &mut impl Write, message: &Value) -> Result<()> {
    let payload = frame(message)?;
    ensure!(payload.len() <= MAX_PACKET + 4, "oversized Tracker reply");
    stream.write_all(&payload)?;
    Ok(())
}

pub(crate) struct Candidate {
    pub(crate) peer: PeerId,
    pub(crate) address: SocketAddr,
    pub(crate) utp: bool,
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
) -> Result<Vec<Candidate>> {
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
                            return candidates(&response, peer);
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
        return candidates(&response, peer);
    }
    bail!("tracker sent no response for this share")
}

fn candidates(response: &Value, peer: PeerId) -> Result<Vec<Candidate>> {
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
    Ok(endpoints
        .into_iter()
        .map(|(peer, address, utp)| Candidate { peer, address, utp })
        .collect())
}

struct Peer {
    last_seen: Instant,
    data: Value,
    writer: Weak<Mutex<Stream>>,
}

type Peers = Mutex<BTreeMap<Vec<u8>, BTreeMap<PeerId, Peer>>>;

pub(crate) fn serve(listener: TcpListener, ttl: Duration, udp: bool) -> Result<()> {
    let peers = Arc::new(Peers::default());
    let sessions = Arc::new(AtomicUsize::new(0));
    if udp {
        let endpoint = utp::Endpoint::bind(listener.local_addr()?)?;
        let peers = Arc::clone(&peers);
        let sessions = Arc::clone(&sessions);
        let raw = Arc::clone(&peers);
        thread::spawn(move || {
            let responses = Mutex::new(ResponseBudget::default());
            let datagram: utp::DatagramHandler = Arc::new(move |data, remote| {
                let message = data.strip_prefix(DATAGRAM)?;
                if !responses.lock().unwrap().allow(remote.ip()) {
                    return None;
                }
                let request = decode(message).ok()?;
                if request.data("m").ok()? != b"get_peers" {
                    return None;
                }
                let mut reply = datagram_peers(&request, remote, &raw, ttl).ok()?;
                let limit = data.len().saturating_mul(4).min(4096);
                let mut peers = reply.field("peers").ok()?.list().ok()?.to_vec();
                loop {
                    let packet = [DATAGRAM, &encode(&reply)].concat();
                    if packet.len() <= limit {
                        return Some(packet);
                    }
                    peers.pop()?;
                    reply.put("peers", Value::List(peers.clone()));
                }
            });
            let _ = endpoint.run(
                Some(Arc::new(move |stream, remote| {
                    let active = sessions.fetch_add(1, Ordering::AcqRel);
                    if active < 512 {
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
                    sessions.fetch_sub(1, Ordering::AcqRel);
                })),
                Some(datagram),
            );
        });
    }
    for stream in listener.incoming() {
        let stream = stream?;
        if sessions.fetch_add(1, Ordering::AcqRel) >= 512 {
            sessions.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let peers = Arc::clone(&peers);
        let sessions = Arc::clone(&sessions);
        thread::spawn(move || {
            let _ = serve_tcp(stream, &peers, ttl);
            sessions.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

fn serve_tcp(stream: TcpStream, shares: &Peers, ttl: Duration) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(75)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let remote = stream.peer_addr()?;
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
    let writer = Arc::new(Mutex::new(writer));
    loop {
        let Some(request) = read(&mut stream)? else {
            continue;
        };
        if request.data("m")? != b"get_peers" {
            continue;
        }
        let (reply, push, pushes) =
            announce(&request, remote, shares, ttl, udp, Arc::downgrade(&writer))?;
        write(&mut *writer.lock().unwrap(), &reply)?;
        for other in pushes {
            if !Arc::ptr_eq(&other, &writer) {
                let _ = write(&mut *other.lock().unwrap(), &push);
            }
        }
    }
}

fn datagram_peers(
    request: &Value,
    remote: SocketAddr,
    shares: &Peers,
    ttl: Duration,
) -> Result<Value> {
    let peer = PeerId::try_from(request.data("peer")?).context("invalid tracker peer ID")?;
    let share = request.data("share")?;
    ensure!(matches!(share.len(), 20 | 32), "invalid tracker share ID");
    // A raw datagram does not establish return reachability. It may look up
    // existing registrations, but may not publish, refresh or push one.
    let peers = shares
        .lock()
        .unwrap()
        .get(share)
        .into_iter()
        .flat_map(|bucket| bucket.iter())
        .filter(|(id, item)| **id != peer && item.last_seen.elapsed() <= ttl)
        .take(16)
        .map(|(_, item)| item.data.clone())
        .collect();
    Ok(dict([
        ("m", bytes(b"peers")),
        ("share", bytes(share)),
        ("ea", bytes(compact(remote))),
        ("peers", Value::List(peers)),
    ]))
}

fn announce(
    request: &Value,
    remote: SocketAddr,
    shares: &Peers,
    ttl: Duration,
    udp: bool,
    writer: Weak<Mutex<Stream>>,
) -> Result<(Value, Value, Vec<Arc<Mutex<Stream>>>)> {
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
    for name in ["la", "la_list"] {
        if let Some(data) = request.get(name) {
            let data = data.bytes()?;
            ensure!(data.len() <= 4096, "oversized local peer address list");
            entry.put(name, bytes(data));
        }
    }
    let (others, pushes) = {
        let mut shares = shares.lock().unwrap();
        let now = Instant::now();
        if shares.len() >= MAX_SHARES {
            shares.retain(|_, peers| {
                peers.retain(|_, peer| now.duration_since(peer.last_seen) <= ttl);
                !peers.is_empty()
            });
        }
        ensure!(
            shares.contains_key(share) || shares.len() < MAX_SHARES,
            "too many tracker shares"
        );
        let bucket = shares.entry(share.to_vec()).or_default();
        bucket.retain(|_, peer| now.duration_since(peer.last_seen) <= ttl);
        ensure!(
            bucket.contains_key(&peer) || bucket.len() < MAX_PEERS,
            "too many tracker peers"
        );
        let changed = bucket.get(&peer).is_none_or(|before| before.data != entry);
        bucket.insert(
            peer,
            Peer {
                last_seen: now,
                data: entry.clone(),
                writer,
            },
        );
        let peers = bucket.iter().filter(|(id, _)| **id != peer);
        let others = peers
            .clone()
            .map(|(_, item)| item.data.clone())
            .collect::<Vec<_>>();
        let pushes = if changed {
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
mod datagram_policy_tests {
    use super::*;

    #[test]
    fn datagram_lookup_does_not_register_its_requester() {
        let registry = Peers::default();
        let share = [1_u8; 20];
        let request = dict([("peer", bytes([2_u8; 20])), ("share", bytes(share))]);
        let address = "127.0.0.1:3000".parse().unwrap();
        let reply = datagram_peers(&request, address, &registry, Duration::from_secs(60)).unwrap();
        assert_eq!(reply.data("share").unwrap(), share);
        assert!(reply.field("peers").unwrap().list().unwrap().is_empty());
        assert!(registry.lock().unwrap().is_empty());
    }
}
