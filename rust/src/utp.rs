// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use rustix::net::{self, sockopt, AddressFamily, SocketType};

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
const MIN_RTO: f64 = 0.25;
const MAX_RTO: f64 = 3.0;
const OUTBOUND_INITIAL_RTO: f64 = 0.3;
const MAX_TRANSMISSIONS: u8 = 12;
const FAST_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(50);
const BASE_DELAY_WINDOW: Duration = Duration::from_secs(120);
const TARGET_DELAY_US: i64 = 100_000;
const MAX_CWND_INCREASE: i64 = 3000;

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
pub(crate) type Handler = Arc<dyn Fn(UnixStream, SocketAddr) + Send + Sync>;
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

    pub(crate) fn connect(self: &Arc<Self>, address: SocketAddr) -> Result<UnixStream> {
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
                    // Like the Python initiator, start with its conservative
                    // post-handshake RTO until the first unambiguous data ACK.
                    worker.rtt.rto = OUTBOUND_INITIAL_RTO;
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
    ) -> Result<(UnixStream, UnixStream, mpsc::Receiver<Packet>)> {
        let mut links = self.links.lock().unwrap();
        ensure!(can_open(&links, address, id), "uTP connection unavailable");
        let (app, bridge) = UnixStream::pair()?;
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
    // Retain selectively acknowledged packets until the cumulative ACK
    // advances past them. They no longer consume the send window.
    sacked: bool,
    transmissions: u8,
}

impl Sent {
    fn bytes(&self) -> usize {
        self.data.len().max(1)
    }

    fn timeout(&self, rto: f64) -> Duration {
        Duration::from_secs_f64(rto * 1.5_f64.powi(i32::from((self.transmissions - 1).min(5))))
    }
}

struct Rtt {
    srtt: f64,
    rttvar: f64,
    rto: f64,
}

impl Default for Rtt {
    fn default() -> Self {
        Self {
            srtt: 0.0,
            rttvar: 0.0,
            rto: 0.5,
        }
    }
}

impl Rtt {
    fn observe(&mut self, sample: Duration) {
        let sample = sample.as_secs_f64();
        if sample == 0.0 {
            return;
        }
        if self.srtt == 0.0 {
            self.srtt = sample;
            self.rttvar = sample / 2.0;
        } else {
            self.rttvar = 0.75 * self.rttvar + 0.25 * (self.srtt - sample).abs();
            self.srtt = 0.875 * self.srtt + 0.125 * sample;
        }
        self.rto = (self.srtt + (4.0 * self.rttvar).max(0.05)).clamp(MIN_RTO, MAX_RTO);
    }
}

struct Connection {
    bridge: UnixStream,
    send_id: u16,
    ack: u16,
    next: u16,
    window: usize,
    cwnd: usize,
    base_delay: Option<(u32, Instant)>,
    rtt: Rtt,
    dup_acks: u8,
    last_ack_seen: Option<u16>,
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
    fn new(bridge: UnixStream, send_id: u16, ack: u16, next: u16, window: usize) -> Self {
        Self {
            bridge,
            send_id,
            ack,
            next,
            window,
            cwnd: SEGMENT * 8,
            base_delay: None,
            rtt: Rtt::default(),
            dup_acks: 0,
            last_ack_seen: None,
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

    fn inflight_bytes(&self) -> usize {
        self.tx
            .iter()
            .filter(|item| !item.sacked)
            .map(Sent::bytes)
            .sum()
    }

    fn update_ledbat(&mut self, delay: u32, released: usize, now: Instant) {
        if released == 0 || delay == 0 {
            return;
        }
        let excess = match self.base_delay {
            Some((base, at))
                if now.saturating_duration_since(at) < BASE_DELAY_WINDOW
                    && (delay.wrapping_sub(base) as i32) >= 0 =>
            {
                delay.wrapping_sub(base)
            }
            _ => {
                self.base_delay = Some((delay, now));
                0
            }
        };
        let off_target =
            (TARGET_DELAY_US - i64::from(excess)).clamp(-TARGET_DELAY_US, TARGET_DELAY_US);
        let change = off_target * MAX_CWND_INCREASE * released as i64
            / (TARGET_DELAY_US * self.cwnd.max(SEGMENT) as i64);
        self.cwnd =
            (self.cwnd as i64 + change).clamp((2 * SEGMENT) as i64, MAX_WINDOW as i64) as usize;
    }

    fn retransmit(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        index: usize,
        now: Instant,
    ) -> Result<()> {
        let item = &self.tx[index];
        self.transmit(socket, address, item.kind, item.seq, &item.data)?;
        let item = &mut self.tx[index];
        item.time = now;
        item.transmissions += 1;
        self.since_send = now;
        self.cwnd = (self.cwnd / 2).max(2 * SEGMENT);
        Ok(())
    }

    fn handle_ack(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        packet: &Packet,
        now: Instant,
    ) -> Result<()> {
        // The send queue is ordered and spans fewer than half the sequence
        // space. Ignore ACKs outside [oldest - 1, next - 1] even across wrap.
        if self
            .tx
            .front()
            .is_none_or(|oldest| distance(packet.ack, oldest.seq.wrapping_sub(1)) < 0)
            || distance(self.next, packet.ack) <= 0
        {
            return Ok(());
        }

        let mut released = 0;
        let mut cumulative = false;
        while self
            .tx
            .front()
            .is_some_and(|item| distance(packet.ack, item.seq) >= 0)
        {
            let item = self.tx.pop_front().unwrap();
            cumulative = true;
            if !item.sacked {
                released += item.bytes();
                // Karn: a retransmitted packet gives no unambiguous RTT sample.
                if item.transmissions == 1 {
                    self.rtt.observe(now.saturating_duration_since(item.time));
                }
            }
        }

        let mut sacked_count = 0;
        for item in &mut self.tx {
            let ahead = distance(item.seq, packet.ack);
            if ahead < 2 {
                continue;
            }
            let bit = ahead as usize - 2;
            if packet
                .sack
                .get(bit / 8)
                .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
            {
                sacked_count += 1;
                if !item.sacked {
                    item.sacked = true;
                    released += item.bytes();
                    if item.transmissions == 1 {
                        self.rtt.observe(now.saturating_duration_since(item.time));
                    }
                }
            }
        }
        // Credit every packet exactly once, even when a later cumulative
        // ACK covers a packet previously reported by SACK.
        self.update_ledbat(packet.delay, released, now);

        if cumulative {
            self.dup_acks = 0;
            self.last_ack_seen = Some(packet.ack);
        } else if !self.tx.is_empty() && packet.kind == STATE {
            self.dup_acks = if self.last_ack_seen == Some(packet.ack) {
                self.dup_acks.saturating_add(1)
            } else {
                self.last_ack_seen = Some(packet.ack);
                1
            };
            if self.dup_acks >= 3 || sacked_count >= 3 {
                if let Some(index) = self.tx.iter().position(|item| !item.sacked) {
                    let item = &self.tx[index];
                    if item.transmissions < MAX_TRANSMISSIONS
                        && now.saturating_duration_since(item.time) >= FAST_RETRANSMIT_INTERVAL
                    {
                        self.retransmit(socket, address, index, now)?;
                        self.dup_acks = 0;
                    }
                }
            }
        }
        Ok(())
    }

    fn check_timeout(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        now: Instant,
    ) -> Result<()> {
        // Recover only the oldest eligible missing packet per timer tick.
        // Retained SACK entries must never be retransmitted.
        if let Some(index) = self.tx.iter().position(|item| {
            !item.sacked && now.saturating_duration_since(item.time) >= item.timeout(self.rtt.rto)
        }) {
            if self.tx[index].transmissions >= MAX_TRANSMISSIONS {
                let _ = self.transmit(socket, address, RESET, self.next, &[]);
                anyhow::bail!("uTP peer did not acknowledge the stream");
            }
            self.retransmit(socket, address, index, now)?;
        }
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
        self.handle_ack(socket, address, &packet, self.since_receive)?;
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
            let mut used = self.inflight_bytes();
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
                        sacked: false,
                        transmissions: 1,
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
                    sacked: false,
                    transmissions: 1,
                });
                used += size.max(1);
            }
            self.check_timeout(socket, address, Instant::now())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    struct AckFixture {
        conn: Connection,
        send: UdpSocket,
        recv: UdpSocket,
        address: SocketAddr,
        now: Instant,
    }

    impl AckFixture {
        fn new(first: u16, count: u16) -> Self {
            let (_app, bridge) = UnixStream::pair().unwrap();
            let send = UdpSocket::bind("127.0.0.1:0").unwrap();
            let recv = UdpSocket::bind("127.0.0.1:0").unwrap();
            recv.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let address = recv.local_addr().unwrap();
            let now = Instant::now();
            let mut conn = Connection::new(bridge, 7, 0, first.wrapping_add(count), MAX_WINDOW);
            for offset in 0..count {
                conn.tx.push_back(Sent {
                    kind: DATA,
                    data: vec![offset as u8; SEGMENT],
                    seq: first.wrapping_add(offset),
                    time: now,
                    sacked: false,
                    transmissions: 1,
                });
            }
            Self {
                conn,
                send,
                recv,
                address,
                now,
            }
        }

        fn ack(&mut self, ack: u16, sack: &[u8], elapsed: Duration) {
            let packet = Packet {
                kind: STATE,
                connection: 7,
                timestamp: 0,
                delay: 10_000,
                window: MAX_WINDOW as u32,
                seq: 10,
                ack,
                sack: sack.to_vec(),
                payload: Vec::new(),
            };
            self.conn
                .handle_ack(&self.send, self.address, &packet, self.now + elapsed)
                .unwrap();
        }

        fn timer(&mut self, elapsed: Duration) -> Result<()> {
            self.conn
                .check_timeout(&self.send, self.address, self.now + elapsed)
        }

        fn read(&self) -> Packet {
            let mut data = [0; 1500];
            let (size, from) = self.recv.recv_from(&mut data).unwrap();
            assert_eq!(from, self.send.local_addr().unwrap());
            Packet::parse(&data[..size]).unwrap()
        }

        fn no_packet(&self) {
            self.recv.set_nonblocking(true).unwrap();
            let result = self.recv.recv_from(&mut [0; 1500]);
            self.recv.set_nonblocking(false).unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn duplicate_acks_fast_retransmit_before_rto_and_are_throttled() {
        let mut f = AckFixture::new(10, 3);
        let early = Duration::from_millis(49);
        for _ in 0..3 {
            f.ack(9, &[], early);
        }
        f.no_packet();
        let before = f.conn.cwnd;
        f.ack(9, &[], FAST_RETRANSMIT_INTERVAL);
        let packet = f.read();
        assert_eq!(
            (packet.kind, packet.seq, packet.payload),
            (DATA, 10, vec![0; SEGMENT])
        );
        assert_eq!(f.conn.cwnd, before / 2);
        assert_eq!(f.conn.tx[0].transmissions, 2);
        assert_eq!(f.conn.rtt.srtt, 0.0);
        for _ in 0..3 {
            f.ack(9, &[], Duration::from_millis(99));
        }
        f.no_packet();
        f.ack(9, &[], Duration::from_millis(100));
        assert_eq!(f.read().seq, 10);
        assert_eq!(f.conn.tx[0].transmissions, 3);
    }

    #[test]
    fn state_packets_trigger_fast_retransmit_on_the_wire() {
        // Exercise the actual packet handler, not just the timer helper.
        // The same wire observation fails on the former implementation
        // because it sends nothing in response to duplicate ACKs.
        let mut f = AckFixture::new(10, 3);
        for item in &mut f.conn.tx {
            item.time = f.now - Duration::from_millis(100);
        }
        let duplicate = Packet {
            kind: STATE,
            connection: 7,
            timestamp: 0,
            delay: 10_000,
            window: MAX_WINDOW as u32,
            seq: 10,
            ack: 9,
            sack: Vec::new(),
            payload: Vec::new(),
        };
        for _ in 0..3 {
            f.conn
                .handle(&f.send, f.address, duplicate.clone())
                .unwrap();
        }
        assert_eq!(f.read().seq, 10);
        f.no_packet();
    }

    #[test]
    fn sack_wrap_retains_packets_and_credits_once_without_retransmitting_them() {
        let mut f = AckFixture::new(65534, 5);
        // SACK starts at cumulative ACK + 2, i.e. 65535, then wraps to 0, 1.
        f.ack(65533, &[7, 0, 0, 0], Duration::from_millis(80));
        assert_eq!(f.read().seq, 65534);
        assert_eq!(f.conn.tx.len(), 5);
        assert_eq!(f.conn.inflight_bytes(), 2 * SEGMENT);
        assert!(f.conn.tx.iter().skip(1).take(3).all(|item| item.sacked));
        assert!(!f.conn.tx[0].sacked);
        let credited = (f.conn.cwnd, f.conn.rtt.srtt, f.conn.rtt.rttvar);
        // Repeating the SACK cannot provide extra congestion or RTT credit,
        // or bypass the fast retransmission spacing.
        f.ack(65533, &[7, 0, 0, 0], Duration::from_millis(81));
        f.no_packet();
        assert_eq!((f.conn.cwnd, f.conn.rtt.srtt, f.conn.rtt.rttvar), credited);
        // Cumulative ACK releases just the retransmitted hole; already
        // credited packets must not distort congestion control or RTT.
        f.ack(1, &[], Duration::from_millis(90));
        assert_eq!(f.conn.tx.len(), 1);
        assert_eq!(f.conn.tx[0].seq, 2);
        assert_eq!(
            (f.conn.rtt.srtt, f.conn.rtt.rttvar),
            (credited.1, credited.2)
        );
        assert_eq!(
            f.conn.cwnd,
            credited.0 + MAX_CWND_INCREASE as usize * SEGMENT / credited.0
        );
    }

    #[test]
    fn invalid_acks_and_unadvertised_sack_bits_do_not_release_or_retransmit() {
        let mut f = AckFixture::new(10, 2);
        let delay = Duration::from_millis(80);
        f.ack(12, &[255], delay); // future ACK
        f.ack(8, &[255], delay); // older than oldest - 1
        assert_eq!(f.conn.tx.len(), 2);
        assert_eq!(f.conn.inflight_bytes(), 2 * SEGMENT);
        assert_eq!(f.conn.dup_acks, 0);
        f.ack(9, &[0b1111_1110], delay); // no outstanding sequences
        f.no_packet();
        assert_eq!(f.conn.tx.len(), 2);
        assert_eq!(f.conn.inflight_bytes(), 2 * SEGMENT);
    }

    #[test]
    fn rtt_uses_smoothed_rtt_variance_and_bounded_rto() {
        let mut rtt = Rtt::default();
        assert_eq!(rtt.rto, 0.5);
        rtt.observe(Duration::from_millis(200));
        assert!((rtt.srtt - 0.2).abs() < 1e-9);
        assert!((rtt.rttvar - 0.1).abs() < 1e-9);
        assert!((rtt.rto - 0.6).abs() < 1e-9);
        rtt.observe(Duration::from_millis(400));
        assert!((rtt.srtt - 0.225).abs() < 1e-9);
        assert!((rtt.rttvar - 0.125).abs() < 1e-9);
        assert!((rtt.rto - 0.725).abs() < 1e-9);
        let mut low = Rtt::default();
        low.observe(Duration::from_millis(1));
        assert_eq!(low.rto, MIN_RTO);
        let mut high = Rtt::default();
        high.observe(Duration::from_secs(10));
        assert_eq!(high.rto, MAX_RTO);
    }

    #[test]
    fn timeout_retransmits_one_eligible_packet_and_backs_off_to_twelve_transmissions() {
        let mut f = AckFixture::new(10, 3);
        f.conn.tx[1].sacked = true;
        f.timer(Duration::from_millis(499)).unwrap();
        f.no_packet();
        f.timer(Duration::from_millis(500)).unwrap();
        assert_eq!(f.read().seq, 10);
        f.no_packet(); // even though seq 12 is also overdue
        f.timer(Duration::from_millis(505)).unwrap();
        assert_eq!(f.read().seq, 12);
        f.no_packet();
        f.timer(Duration::from_millis(1249)).unwrap();
        f.no_packet();
        f.timer(Duration::from_millis(1250)).unwrap();
        assert_eq!(f.read().seq, 10);
        // ACKing earlier holes leaves only the last unsacked packet. Verify
        // the exact threshold and capped exponent without sleeping.
        let mut f = AckFixture::new(20, 1);
        f.conn.tx[0].transmissions = 11;
        let due = f.conn.tx[0].timeout(f.conn.rtt.rto);
        assert_eq!(due, Duration::from_micros(3_796_875));
        f.timer(due - Duration::from_millis(1)).unwrap();
        f.no_packet();
        f.timer(due).unwrap();
        assert_eq!(f.read().seq, 20);
        assert_eq!(f.conn.tx[0].transmissions, MAX_TRANSMISSIONS);
        for _ in 0..3 {
            f.ack(19, &[], due + Duration::from_millis(100));
        }
        f.no_packet(); // fast retransmit must respect the same bound
        f.timer(due * 2).unwrap_err();
        assert_eq!(f.read().kind, RESET);
    }

    #[test]
    fn ledbat_ages_base_delay_and_clamps_queue_penalty_and_timestamp_wrap() {
        let mut f = AckFixture::new(1, 0);
        let start = f.now;
        f.conn.update_ledbat(10_000, SEGMENT, start);
        let initial = f.conn.cwnd;
        f.conn
            .update_ledbat(500_000, SEGMENT, start + Duration::from_secs(119));
        assert_eq!(f.conn.base_delay, Some((10_000, start)));
        assert_eq!(
            f.conn.cwnd,
            initial - MAX_CWND_INCREASE as usize * SEGMENT / initial
        );
        let before = f.conn.cwnd;
        let aged = start + BASE_DELAY_WINDOW;
        f.conn.update_ledbat(500_000, SEGMENT, aged);
        assert_eq!(f.conn.base_delay, Some((500_000, aged)));
        assert!(f.conn.cwnd > before);
        f.conn.base_delay = Some((u32::MAX - 100, aged));
        f.conn
            .update_ledbat(100, SEGMENT, aged + Duration::from_secs(1));
        assert_eq!(f.conn.base_delay, Some((u32::MAX - 100, aged)));
        let lower = aged + Duration::from_secs(2);
        f.conn.update_ledbat(u32::MAX - 200, SEGMENT, lower);
        assert_eq!(f.conn.base_delay, Some((u32::MAX - 200, lower)));
    }
}
