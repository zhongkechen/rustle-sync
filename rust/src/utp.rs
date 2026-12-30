// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use rustix::net::{self, sockopt, AddressFamily, SocketType};

use crate::bridge_stream::{self, BridgeStream};
use crate::crypto::random;

const DATA: u8 = 0;
const FIN: u8 = 1;
const STATE: u8 = 2;
const RESET: u8 = 3;
const SYN: u8 = 4;
const HEADER: usize = 20;
const SEGMENT: usize = 1260;
const MAX_WINDOW: usize = 512 * 1024;
const MAX_LINKS: usize = 128;
const MAX_LINKS_PER_IP: usize = 16;
const MAX_PENDING: usize = 128;
const MAX_PENDING_PER_IP: usize = 4;
const PENDING_TIMEOUT: Duration = Duration::from_secs(4);
const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(8);
const TICK: Duration = Duration::from_millis(5);
const ACK_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone)]
struct Packet {
    kind: u8,
    connection: u16,
    timestamp: u32,
    delay: u32,
    window: u32,
    seq: u16,
    ack: u16,
    sack: Vec<u8>,
    payload: Vec<u8>,
}

impl Packet {
    fn parse(data: &[u8]) -> Option<Self> {
        let &[typ, mut extension, ref header @ ..] = data.get(..HEADER)? else {
            return None;
        };
        if typ & 15 != 1 || typ >> 4 > SYN {
            return None;
        }
        let kind = typ >> 4;
        let mut rest = &data[HEADER..];
        let mut sack = Vec::new();
        for _ in 0..8 {
            if extension == 0 {
                if rest.len() > 1400 || (!matches!(kind, DATA | FIN) && !rest.is_empty()) {
                    return None;
                }
                return Some(Self {
                    kind,
                    connection: u16::from_be_bytes(header[..2].try_into().ok()?),
                    timestamp: u32::from_be_bytes(header[2..6].try_into().ok()?),
                    delay: u32::from_be_bytes(header[6..10].try_into().ok()?),
                    window: u32::from_be_bytes(header[10..14].try_into().ok()?),
                    seq: u16::from_be_bytes(header[14..16].try_into().ok()?),
                    ack: u16::from_be_bytes(header[16..18].try_into().ok()?),
                    sack,
                    payload: rest.to_vec(),
                });
            }
            let (fields, tail) = rest.split_at_checked(2)?;
            let (value, following) = tail.split_at_checked(usize::from(fields[1]))?;
            if extension == 1 {
                sack = value.to_vec();
            }
            extension = fields[0];
            rest = following;
        }
        None
    }

    fn send(&self, socket: &UdpSocket, remote: SocketAddr) -> io::Result<()> {
        let mut data = Vec::with_capacity(HEADER + self.sack.len() + 2 + self.payload.len());
        data.extend([self.kind << 4 | 1, u8::from(!self.sack.is_empty())]);
        data.extend(self.connection.to_be_bytes());
        data.extend(clock().to_be_bytes());
        data.extend(self.delay.to_be_bytes());
        data.extend(self.window.to_be_bytes());
        data.extend(self.seq.to_be_bytes());
        data.extend(self.ack.to_be_bytes());
        if !self.sack.is_empty() {
            data.extend([0, self.sack.len() as u8]);
            data.extend(&self.sack);
        }
        data.extend(&self.payload);
        let remote = wire_target(socket.local_addr().unwrap_or(remote), remote);
        socket.send_to(&data, remote)?;
        Ok(())
    }
}

fn clock() -> u32 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u32
}

fn distance(left: u16, right: u16) -> i16 {
    left.wrapping_sub(right) as i16
}

#[derive(Clone, Copy)]
struct PendingSyn {
    incoming_seq: u16,
    challenge_seq: u16,
    started: Instant,
}

type Links = BTreeMap<(SocketAddr, u16), mpsc::SyncSender<Packet>>;
pub(crate) type Handler = Arc<dyn Fn(BridgeStream, SocketAddr) + Send + Sync>;
pub(crate) type DatagramHandler = Arc<dyn Fn(&[u8], SocketAddr) -> Option<Vec<u8>> + Send + Sync>;

pub(crate) fn wire_target(local: SocketAddr, remote: SocketAddr) -> SocketAddr {
    match (local, remote) {
        (SocketAddr::V6(bound), SocketAddr::V4(v4)) if bound.ip().is_unspecified() => {
            let ip = v4.ip().to_ipv6_mapped();
            SocketAddr::V6(SocketAddrV6::new(ip, v4.port(), 0, 0))
        }
        _ => remote,
    }
}

pub(crate) fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    if let SocketAddr::V6(v6) = address {
        if v6.ip().is_unspecified() {
            let fd = net::socket(AddressFamily::INET6, SocketType::DGRAM, None)?;
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            let _ = sockopt::set_ipv6_v6only(&fd, false);
            net::bind(&fd, &address)?;
            return Ok(UdpSocket::from(fd));
        }
    }
    UdpSocket::bind(address)
}

pub(crate) struct Endpoint {
    socket: UdpSocket,
    local: SocketAddr,
    links: Mutex<Links>,
    datagrams: Mutex<BTreeMap<SocketAddr, mpsc::SyncSender<Vec<u8>>>>,
}

impl Endpoint {
    pub(crate) fn bind(address: SocketAddr) -> Result<Arc<Self>> {
        let socket = bind_udp(address)?;
        let local = socket.local_addr()?;
        Ok(Arc::new(Self {
            socket,
            local,
            links: Mutex::new(BTreeMap::new()),
            datagrams: Mutex::new(BTreeMap::new()),
        }))
    }

    pub(crate) fn address(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    pub(crate) fn port(&self) -> u16 {
        self.local.port()
    }

    pub(crate) fn socket(&self) -> Result<UdpSocket> {
        Ok(self.socket.try_clone()?)
    }

    pub(crate) fn punch(&self, address: SocketAddr) {
        let target = wire_target(self.local, address);
        let _ = self.socket.send_to(&[0], target);
    }

    pub(crate) fn request(&self, address: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
        let (sender, receiver) = mpsc::sync_channel(1);
        {
            let mut datagrams = self.datagrams.lock().unwrap();
            ensure!(
                !datagrams.contains_key(&address),
                "UDP request is already pending"
            );
            datagrams.insert(address, sender);
        }
        let result = (|| {
            let target = wire_target(self.local, address);
            self.socket.send_to(payload, target)?;
            Ok(receiver.recv_timeout(Duration::from_secs(3))?)
        })();
        self.datagrams.lock().unwrap().remove(&address);
        result
    }

    pub(crate) fn run(
        self: Arc<Self>,
        incoming: Option<Handler>,
        datagram: Option<DatagramHandler>,
    ) -> Result<()> {
        let mut data = [0; 4096];
        let mut pending: BTreeMap<(SocketAddr, u16), PendingSyn> = BTreeMap::new();
        loop {
            let (len, address) = self.socket.recv_from(&mut data)?;
            let address = crate::tracker::canonical_address(address);
            let Some(packet) = Packet::parse(&data[..len]) else {
                if len > 1 {
                    if let Some(pending) = self.datagrams.lock().unwrap().get(&address) {
                        let _ = pending.try_send(data[..len].to_vec());
                    }
                    if let Some(reply) = datagram
                        .as_ref()
                        .and_then(|handler| handler(&data[..len], address))
                    {
                        let target = wire_target(self.local, address);
                        let _ = self.socket.send_to(&reply, target);
                    }
                }
                continue;
            };
            let id = if packet.kind == SYN {
                packet.connection.wrapping_add(1)
            } else {
                packet.connection
            };
            let key = (address, id);
            if packet.kind == SYN && (!packet.payload.is_empty() || packet.ack != 0) {
                continue;
            }
            let dispatch = self.links.lock().unwrap().get(&key).cloned();
            if let Some(active) = dispatch {
                let _ = active.try_send(packet);
                continue;
            }
            let Some(handler) = incoming.as_ref() else {
                continue;
            };
            pending.retain(|_, syn| syn.started.elapsed() < PENDING_TIMEOUT);
            if packet.kind == SYN {
                let syn = if let Some(&known) = pending.get(&key) {
                    if known.incoming_seq != packet.seq {
                        continue;
                    }
                    known
                } else {
                    if pending.len() >= MAX_PENDING
                        || pending
                            .keys()
                            .filter(|(peer, _)| peer.ip() == address.ip())
                            .count()
                            >= MAX_PENDING_PER_IP
                        || !can_open(&self.links.lock().unwrap(), address, id)
                    {
                        continue;
                    }
                    let syn = PendingSyn {
                        incoming_seq: packet.seq,
                        challenge_seq: u16::from_be_bytes(random()),
                        started: Instant::now(),
                    };
                    pending.insert(key, syn);
                    syn
                };
                let reply = Packet {
                    kind: STATE,
                    connection: packet.connection,
                    timestamp: 0,
                    delay: clock().wrapping_sub(packet.timestamp),
                    window: MAX_WINDOW as u32,
                    seq: syn.challenge_seq,
                    ack: syn.incoming_seq,
                    sack: Vec::new(),
                    payload: Vec::new(),
                };
                let _ = reply.send(&self.socket, address);
                continue;
            }
            let Some(&syn) = pending.get(&key) else {
                continue;
            };
            if !matches!(packet.kind, DATA | FIN | STATE)
                || packet.seq != syn.incoming_seq.wrapping_add(1)
                || (packet.ack != syn.challenge_seq
                    && packet.ack != syn.challenge_seq.wrapping_sub(1))
            {
                continue;
            }
            pending.remove(&key);
            if let Ok((stream, bridge, receiver)) = self.register(address, id) {
                let node = Arc::clone(&self);
                let handler = Arc::clone(handler);
                thread::spawn(move || {
                    let mut worker = Connection::new(
                        bridge,
                        id.wrapping_sub(1),
                        syn.incoming_seq,
                        syn.challenge_seq,
                        packet.window as usize,
                    );
                    let address = key.0;
                    if worker.handle(&node.socket, address, packet).is_ok() {
                        thread::spawn(move || handler(stream, address));
                        let _ = worker.run(&node.socket, address, receiver);
                    }
                    node.links.lock().unwrap().remove(&key);
                });
            }
        }
    }

    pub(crate) fn connect(self: &Arc<Self>, address: SocketAddr) -> Result<BridgeStream> {
        let id = u16::from_be_bytes(random());
        let (stream, bridge, receiver) = self.register(address, id)?;
        match self.handshake(address, id, &receiver) {
            Ok(packet) => {
                let node = Arc::clone(self);
                thread::spawn(move || {
                    let mut worker = Connection::new(
                        bridge,
                        id.wrapping_add(1),
                        packet.seq.wrapping_sub(1),
                        2,
                        packet.window as usize,
                    );
                    worker.reply_delay = clock().wrapping_sub(packet.timestamp);
                    let _ = worker.handle(&node.socket, address, packet);
                    let _ = worker.run(&node.socket, address, receiver);
                    node.links.lock().unwrap().remove(&(address, id));
                });
                Ok(stream)
            }
            Err(error) => {
                self.links.lock().unwrap().remove(&(address, id));
                Err(error)
            }
        }
    }

    fn handshake(
        &self,
        address: SocketAddr,
        connection: u16,
        receiver: &mpsc::Receiver<Packet>,
    ) -> Result<Packet> {
        let opening = Packet {
            kind: SYN,
            connection,
            timestamp: 0,
            delay: 0,
            window: MAX_WINDOW as u32,
            ack: 0,
            seq: 1,
            sack: Vec::new(),
            payload: Vec::new(),
        };
        for _ in 0..8 {
            opening.send(&self.socket, address)?;
            if let Ok(packet) = receiver.recv_timeout(Duration::from_millis(350)) {
                ensure!(packet.kind != RESET, "uTP connection refused");
                if matches!(packet.kind, STATE | DATA) && packet.ack == 1 {
                    return Ok(packet);
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "uTP connection timed out").into())
    }

    fn register(
        &self,
        address: SocketAddr,
        id: u16,
    ) -> Result<(BridgeStream, BridgeStream, mpsc::Receiver<Packet>)> {
        let mut links = self.links.lock().unwrap();
        ensure!(can_open(&links, address, id), "uTP connection unavailable");
        let (app, bridge) = bridge_stream::pair()?;
        bridge.set_nonblocking(true)?;
        let (sender, receiver) = mpsc::sync_channel(512);
        links.insert((address, id), sender);
        Ok((app, bridge, receiver))
    }
}

fn can_open(links: &Links, address: SocketAddr, id: u16) -> bool {
    links.len() < MAX_LINKS
        && !links.contains_key(&(address, id))
        && links
            .keys()
            .filter(|(peer, _)| peer.ip() == address.ip())
            .count()
            < MAX_LINKS_PER_IP
}

struct Sent {
    kind: u8,
    data: Vec<u8>,
    seq: u16,
    time: Instant,
    retries: u8,
}

struct Connection {
    bridge: BridgeStream,
    send_id: u16,
    ack: u16,
    next: u16,
    window: usize,
    cwnd: usize,
    base_delay: Option<u32>,
    reply_delay: u32,
    tx: VecDeque<Sent>,
    rx: VecDeque<Vec<u8>>,
    future: BTreeMap<u16, (u8, Vec<u8>)>,
    queued: usize,
    since_receive: Instant,
    since_send: Instant,
    remote_fin: bool,
    local_fin: bool,
    fin_started: Option<Instant>,
}

impl Connection {
    fn new(bridge: BridgeStream, send_id: u16, ack: u16, next: u16, window: usize) -> Self {
        Self {
            bridge,
            send_id,
            ack,
            next,
            window,
            cwnd: SEGMENT * 8,
            base_delay: None,
            reply_delay: 0,
            tx: VecDeque::new(),
            rx: VecDeque::new(),
            future: BTreeMap::new(),
            queued: 0,
            since_receive: Instant::now(),
            since_send: Instant::now(),
            remote_fin: false,
            local_fin: false,
            fin_started: None,
        }
    }

    fn transmit(
        &self,
        socket: &UdpSocket,
        address: SocketAddr,
        kind: u8,
        seq: u16,
        payload: &[u8],
    ) -> Result<()> {
        let mut sack = Vec::new();
        if kind == STATE && !self.future.is_empty() {
            sack.resize(64, 0);
            for &seq in self.future.keys() {
                if let Ok(bit) = usize::try_from(distance(seq, self.ack.wrapping_add(2))) {
                    if let Some(byte) = sack.get_mut(bit / 8) {
                        *byte |= 1 << (bit % 8);
                    }
                }
            }
            let bytes = sack
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |index| (index + 1).next_multiple_of(4));
            sack.truncate(bytes);
        }
        Packet {
            kind,
            connection: self.send_id,
            timestamp: 0,
            delay: self.reply_delay,
            window: MAX_WINDOW.saturating_sub(self.queued) as u32,
            seq,
            ack: self.ack,
            sack,
            payload: payload.to_vec(),
        }
        .send(socket, address)?;
        Ok(())
    }

    fn handle(&mut self, socket: &UdpSocket, address: SocketAddr, packet: Packet) -> Result<()> {
        ensure!(packet.kind != RESET, "uTP peer reset the stream");
        self.since_receive = Instant::now();
        self.reply_delay = clock().wrapping_sub(packet.timestamp);
        self.window = packet.window as usize;
        if packet.kind == SYN {
            return self.transmit(socket, address, STATE, self.next, &[]);
        }
        let bytes_before: usize = self.tx.iter().map(|item| item.data.len()).sum();
        if distance(self.next, packet.ack) > 0 {
            self.tx.retain(|item| {
                let ahead = distance(item.seq, packet.ack);
                ahead > 0
                    && (ahead < 2
                        || packet
                            .sack
                            .get((ahead as usize - 2) / 8)
                            .is_none_or(|byte| byte & (1 << ((ahead as usize - 2) % 8)) == 0))
            });
        }
        let released = bytes_before - self.tx.iter().map(|item| item.data.len()).sum::<usize>();
        if released > 0 && packet.delay != 0 {
            let base = self.base_delay.unwrap_or(packet.delay);
            let base = if (packet.delay.wrapping_sub(base) as i32) < 0 {
                packet.delay
            } else {
                base
            };
            self.base_delay = Some(base);
            let excess = packet.delay.wrapping_sub(base).min(200_000);
            let change = (100_000 - i64::from(excess)) * 3000 * released as i64
                / (100_000 * self.cwnd as i64);
            self.cwnd =
                (self.cwnd as i64 + change).clamp((2 * SEGMENT) as i64, MAX_WINDOW as i64) as usize;
        }
        if matches!(packet.kind, DATA | FIN) {
            let ahead = distance(packet.seq, self.ack.wrapping_add(1));
            if !self.remote_fin
                && (0..512).contains(&ahead)
                && self.queued + packet.payload.len() + if ahead == 0 { 0 } else { 4096 }
                    <= MAX_WINDOW
                && !self.future.contains_key(&packet.seq)
            {
                self.queued += packet.payload.len();
                self.future
                    .insert(packet.seq, (packet.kind, packet.payload));
                while let Some((kind, bytes)) = self.future.remove(&self.ack.wrapping_add(1)) {
                    self.ack = self.ack.wrapping_add(1);
                    if !bytes.is_empty() {
                        self.rx.push_back(bytes);
                    }
                    if kind == FIN {
                        self.remote_fin = true;
                        break;
                    }
                }
            }
            self.transmit(socket, address, STATE, self.next, &[])?;
        }
        Ok(())
    }

    fn run(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        packets: mpsc::Receiver<Packet>,
    ) -> Result<()> {
        let mut offset = 0;
        let mut data = [0; SEGMENT];
        loop {
            if let Ok(packet) = packets.recv_timeout(TICK) {
                self.handle(socket, address, packet)?;
                for packet in packets.try_iter().take(512) {
                    self.handle(socket, address, packet)?;
                }
            }
            let before = self.queued;
            while let Some(piece) = self.rx.front() {
                match self.bridge.write(&piece[offset..]) {
                    Ok(0) => break,
                    Ok(size) => {
                        self.queued -= size;
                        offset += size;
                        if offset == piece.len() {
                            self.rx.pop_front();
                            offset = 0;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            if self.remote_fin && self.rx.is_empty() {
                let _ = self.bridge.shutdown(Shutdown::Write);
                if self.local_fin && self.tx.is_empty() {
                    return Ok(());
                }
            }
            let mut used: usize = self.tx.iter().map(|item| item.data.len()).sum();
            if !self.local_fin && used >= self.cwnd.min(self.window) {
                // A peeking read detects EOF even when the data window is closed,
                // without discarding application bytes still queued for delivery.
                if rustix::net::recv(
                    &self.bridge,
                    &mut [0][..],
                    rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
                )
                .is_ok_and(|(_, n)| n == 0)
                {
                    let next = self.next;
                    self.transmit(socket, address, FIN, next, &[])?;
                    self.next = next.wrapping_add(1);
                    self.since_send = Instant::now();
                    self.fin_started = Some(self.since_send);
                    self.local_fin = true;
                    self.tx.push_back(Sent {
                        kind: FIN,
                        data: Vec::new(),
                        seq: next,
                        time: self.since_send,
                        retries: 0,
                    });
                }
            }
            while !self.local_fin && used < self.cwnd.min(self.window) && self.tx.len() < 512 {
                let budget = data.len().min(self.cwnd.min(self.window) - used);
                let (kind, size) = match self.bridge.read(&mut data[..budget]) {
                    Ok(0) => (FIN, 0),
                    Ok(size) => (DATA, size),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                let next = self.next;
                self.transmit(socket, address, kind, next, &data[..size])?;
                self.next = next.wrapping_add(1);
                self.since_send = Instant::now();
                self.local_fin = kind == FIN;
                if self.local_fin {
                    self.fin_started = Some(self.since_send);
                }
                self.tx.push_back(Sent {
                    kind,
                    data: data[..size].to_vec(),
                    seq: next,
                    time: self.since_send,
                    retries: 0,
                });
                used += size;
            }
            if self
                .tx
                .iter()
                .any(|item| item.time.elapsed() >= ACK_TIMEOUT * (1 << item.retries.min(3)))
            {
                let mut tx = std::mem::take(&mut self.tx);
                for item in &mut tx {
                    if item.time.elapsed() < ACK_TIMEOUT * (1 << item.retries.min(3)) {
                        continue;
                    }
                    ensure!(item.retries < 8, "uTP peer did not acknowledge the stream");
                    self.transmit(socket, address, item.kind, item.seq, &item.data)?;
                    item.time = Instant::now();
                    item.retries += 1;
                    self.since_send = item.time;
                }
                self.tx = tx;
                self.cwnd = (self.cwnd / 2).max(2 * SEGMENT);
            }
            if self.since_send.elapsed() >= Duration::from_secs(5)
                || before > self.queued && before > MAX_WINDOW / 2
            {
                self.transmit(socket, address, STATE, self.next, &[])?;
                self.since_send = Instant::now();
            }
            ensure!(
                self.fin_started
                    .is_none_or(|since| since.elapsed() < HALF_CLOSE_TIMEOUT),
                "uTP peer did not finish closing the stream"
            );
            ensure!(
                self.since_receive.elapsed() < Duration::from_secs(45),
                "uTP peer stopped responding"
            );
        }
    }
}
