// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};

use crate::hub_io::{keepalive, ConnectionBudget, Output};
use crate::tracker::canonical_address;
use crate::wire::PeerId;

mod client;
pub(crate) use client::Client;

const HEADER: usize = 34;
const MAX_PAYLOAD: usize = 1400;
const REGISTER: u8 = 1;
const CONNECT: u8 = 2;
const ACCEPT: u8 = 3;
const DATA: u8 = 4;
const CLOSE: u8 = 5;

struct Frame {
    op: u8,
    peer: PeerId,
    conn: u32,
    payload: Vec<u8>,
}

impl Frame {
    fn read(socket: &mut impl Read) -> Result<Self> {
        let mut header = [0; HEADER];
        socket.read_exact(&mut header)?;
        let total = u16::from_be_bytes(header[..2].try_into().unwrap()) as usize;
        ensure!(
            header[2] == 1
                && (REGISTER..=CLOSE).contains(&header[3])
                && (HEADER..=HEADER + MAX_PAYLOAD).contains(&total),
            "invalid relay frame"
        );
        let mut payload = vec![0; total - HEADER];
        socket.read_exact(&mut payload)?;
        Ok(Self {
            op: header[3],
            peer: header[10..30].try_into().unwrap(),
            conn: u32::from_be_bytes(header[30..].try_into().unwrap()),
            payload,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.payload.len());
        bytes.extend(((HEADER + self.payload.len()) as u16).to_be_bytes());
        bytes.extend([1, self.op]);
        bytes.extend([0; 6]);
        bytes.extend(self.peer);
        bytes.extend(self.conn.to_be_bytes());
        bytes.extend(&self.payload);
        bytes
    }

    fn send(&self, socket: &mut TcpStream) -> Result<()> {
        socket.write_all(&self.encode())?;
        Ok(())
    }

    fn close(peer: PeerId, conn: u32) -> Self {
        Self {
            op: CLOSE,
            peer,
            conn,
            payload: Vec::new(),
        }
    }
}

const MAX_CONNECTIONS: usize = 1024;
const MAX_CONNECTIONS_PER_IP: usize = 64;
const MAX_ROUTES: usize = 4096;
const MAX_ROUTES_PER_PEER: usize = 128;
const MAX_ROUTES_PER_IP: usize = 512;
const ROUTE_TTL: Duration = Duration::from_secs(15);
const RECORD_TTL: Duration = Duration::from_secs(15);
type Route = (PeerId, PeerId, u32);

struct RouteState {
    initiator: PeerId,
    expiry: Option<Instant>,
    ips: [IpAddr; 2],
}

#[derive(Default)]
struct Routes {
    entries: BTreeMap<Route, RouteState>,
    totals: BTreeMap<PeerId, usize>,
    ip_totals: BTreeMap<IpAddr, usize>,
}

fn unique_ips(ips: [IpAddr; 2]) -> impl Iterator<Item = IpAddr> {
    let second = (ips[0] != ips[1]).then_some(ips[1]);
    std::iter::once(ips[0]).chain(second)
}

impl Routes {
    fn add(&mut self, route: Route, initiator: PeerId, now: Instant, ips: [IpAddr; 2]) -> bool {
        if self.entries.len() >= MAX_ROUTES
            || [route.0, route.1].iter().any(|peer| {
                self.totals.get(peer).copied().unwrap_or_default() >= MAX_ROUTES_PER_PEER
            })
            || unique_ips(ips)
                .any(|ip| self.ip_totals.get(&ip).copied().unwrap_or_default() >= MAX_ROUTES_PER_IP)
            || self.entries.contains_key(&route)
        {
            return false;
        }
        for peer in [route.0, route.1] {
            *self.totals.entry(peer).or_default() += 1;
        }
        for ip in unique_ips(ips) {
            *self.ip_totals.entry(ip).or_default() += 1;
        }
        self.entries.insert(
            route,
            RouteState {
                initiator,
                expiry: Some(now + ROUTE_TTL),
                ips,
            },
        );
        true
    }

    fn accept(&mut self, route: Route, initiator: PeerId, now: Instant) -> bool {
        if let Some(state) = self.entries.get_mut(&route) {
            if state.initiator == initiator && state.expiry.is_some_and(|expiry| now < expiry) {
                state.expiry = None;
                return true;
            }
        }
        false
    }

    fn remove(&mut self, route: Route) -> bool {
        let Some(state) = self.entries.remove(&route) else {
            return false;
        };
        for peer in [route.0, route.1] {
            let count = self.totals.get_mut(&peer).expect("route quota is tracked");
            *count -= 1;
            if *count == 0 {
                self.totals.remove(&peer);
            }
        }
        for ip in unique_ips(state.ips) {
            let count = self
                .ip_totals
                .get_mut(&ip)
                .expect("route IP quota is tracked");
            *count -= 1;
            if *count == 0 {
                self.ip_totals.remove(&ip);
            }
        }
        true
    }

    fn expired(&self, now: Instant) -> Vec<Route> {
        self.entries
            .iter()
            .filter_map(|(route, state)| {
                state.expiry.filter(|expiry| *expiry <= now).map(|_| *route)
            })
            .collect()
    }
}

struct Session {
    output: Arc<Output>,
    probe: TcpStream,
    ip: IpAddr,
}

impl Session {
    fn alive(&self) -> bool {
        connection_alive(&self.probe)
    }
}

#[derive(Default)]
struct Relay {
    peers: BTreeMap<PeerId, Session>,
    routes: Routes,
}

impl Relay {
    fn peer_ips(&self, route: Route) -> Option<[IpAddr; 2]> {
        Some([self.peers.get(&route.0)?.ip, self.peers.get(&route.1)?.ip])
    }

    fn forward(&mut self, local: PeerId, frame: Frame) {
        let remote = frame.peer;
        let id = frame.conn;
        let op = frame.op;
        let route = (local.min(remote), local.max(remote), id);
        let allowed = remote != local
            && self.peers.contains_key(&remote)
            && match op {
                CONNECT => self
                    .peer_ips(route)
                    .is_some_and(|ips| self.routes.add(route, local, Instant::now(), ips)),
                ACCEPT => self.routes.accept(route, remote, Instant::now()),
                DATA => self
                    .routes
                    .entries
                    .get(&route)
                    .is_some_and(|state| state.expiry.is_none()),
                CLOSE => self.routes.remove(route),
                _ => false,
            };
        if allowed {
            if self.peers.get(&remote).unwrap().output.send(
                Frame {
                    peer: local,
                    ..frame
                }
                .encode(),
            ) {
                return;
            }
            self.routes.remove(route);
        }
        if op != CLOSE {
            if let Some(sender) = self.peers.get(&local) {
                sender.output.send(Frame::close(remote, id).encode());
            }
        }
    }

    fn expire(&mut self) {
        for (first, second, id) in self.routes.expired(Instant::now()) {
            self.routes.remove((first, second, id));
            for (local, remote) in [(first, second), (second, first)] {
                if let Some(target) = self.peers.get(&local) {
                    target.output.send(Frame::close(remote, id).encode());
                }
            }
        }
    }

    fn unregister(&mut self, peer: PeerId, owner: &Arc<Output>) {
        if self
            .peers
            .get(&peer)
            .is_none_or(|session| !Arc::ptr_eq(&session.output, owner))
        {
            return;
        }
        self.peers.remove(&peer);
        let routes: Vec<_> = self
            .routes
            .entries
            .keys()
            .filter(|(first, second, _)| *first == peer || *second == peer)
            .copied()
            .collect();
        for (first, second, id) in routes {
            self.routes.remove((first, second, id));
            if let Some(target) = self
                .peers
                .get(&(if first == peer { second } else { first }))
            {
                target.output.send(Frame::close(peer, id).encode());
            }
        }
    }
}

fn connection_alive(socket: &TcpStream) -> bool {
    let mut pollfd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pollfd, 1, 0) };
    ready >= 0 && pollfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0
}

/// An idle registered socket stays compatible with peers that do not send
/// protocol keepalives. Once a record starts, its remaining bytes have a deadline.
struct RecordReader<'a> {
    socket: &'a mut TcpStream,
    deadline: Option<Instant>,
}

impl Read for RecordReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let timeout = self
            .deadline
            .map(|d| d.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.socket.set_read_timeout(timeout)?;
        let n = self.socket.read(out)?;
        if n != 0 && self.deadline.is_none() {
            self.deadline = Some(Instant::now() + RECORD_TTL);
        }
        Ok(n)
    }
}

pub(crate) fn serve(listener: TcpListener) -> Result<()> {
    let sessions = Arc::new(ConnectionBudget::default());
    let relay = Arc::new(Mutex::new(Relay::default()));
    let weak = Arc::downgrade(&relay);
    thread::spawn(move || {
        while let Some(relay) = weak.upgrade() {
            relay.lock().unwrap().expire();
            drop(relay);
            thread::sleep(Duration::from_secs(1));
        }
    });
    for stream in listener.incoming() {
        let stream = stream?;
        let ip = canonical_address(stream.peer_addr()?).ip();
        let Some(permit) = sessions.acquire(ip, MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP) else {
            continue;
        };
        let relay = Arc::clone(&relay);
        thread::spawn(move || {
            let _permit = permit;
            let _ = serve_connection(stream, &relay);
        });
    }
    Ok(())
}

fn serve_connection(mut socket: TcpStream, relay: &Mutex<Relay>) -> Result<()> {
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.set_nodelay(true)?;
    keepalive(&socket);
    let registration = Frame::read(&mut RecordReader {
        socket: &mut socket,
        deadline: Some(Instant::now() + RECORD_TTL),
    })?;
    ensure!(
        registration.op == REGISTER && registration.payload.is_empty(),
        "expected relay registration"
    );
    let peer = registration.peer;
    let ip = canonical_address(socket.peer_addr()?).ip();
    let probe = socket.try_clone()?;
    let writer = {
        let mut state = relay.lock().unwrap();
        let stale = state
            .peers
            .get(&peer)
            .map(|existing| (existing.alive(), Arc::clone(&existing.output)));
        if let Some((alive, output)) = stale {
            ensure!(!alive, "relay registration is already active");
            // The previous owner is gone, but cleanup has not finished.
            // Drop leftover routes before the new connection can inherit them.
            output.close();
            state.unregister(peer, &output);
        }
        // Claim ownership until this connection and its route state are
        // cleaned up together. Vacant IDs are still unauthenticated.
        let writer = Output::start(socket.try_clone()?.into(), 256)?;
        state.peers.insert(
            peer,
            Session {
                output: Arc::clone(&writer),
                probe,
                ip,
            },
        );
        writer
    };
    let result = loop {
        let incoming = match Frame::read(&mut RecordReader {
            socket: &mut socket,
            deadline: None,
        }) {
            Ok(frame) => frame,
            Err(error) => break Err(error),
        };
        relay.lock().unwrap().forward(peer, incoming);
    };
    writer.close();
    relay.lock().unwrap().unregister(peer, &writer);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    #[test]
    fn route_book_releases_expired_and_closed_entries() {
        let left = [1; 20];
        let right = [2; 20];
        let route = (left, right, 7);
        let time = Instant::now();
        let ips = [loopback(), loopback()];
        let mut book = Routes::default();
        assert!(book.add(route, left, time, ips));
        assert!(book.expired(time).is_empty());
        assert_eq!(book.expired(time + ROUTE_TTL), [route]);
        assert!(book.remove(route));
        assert!(book.totals.is_empty());
        assert!(book.ip_totals.is_empty());
        assert!(book.add(route, left, time, ips));
        assert!(book.accept(route, left, time));
        assert!(book.expired(time + ROUTE_TTL).is_empty());
        assert!(book.remove(route));
        assert!(book.totals.is_empty());
        assert!(book.ip_totals.is_empty());
    }

    #[test]
    fn route_book_enforces_per_peer_and_per_ip_quotas() {
        let time = Instant::now();
        let ip = loopback();
        let mut book = Routes::default();
        let left = [1; 20];
        for i in 0..MAX_ROUTES_PER_PEER {
            let right = {
                let mut id = [2; 20];
                id[0] = (i / 256) as u8;
                id[1] = (i % 256) as u8;
                id
            };
            assert!(book.add((left, right, i as u32), left, time, [ip, ip]));
        }
        assert!(!book.add((left, [9; 20], 999), left, time, [ip, ip]));

        let mut book = Routes::default();
        for i in 0..MAX_ROUTES_PER_IP {
            let mut first = [3; 20];
            first[0] = (i / 256) as u8;
            first[1] = (i % 256) as u8;
            let mut second = [4; 20];
            second[0] = first[0];
            second[1] = first[1];
            assert!(book.add((first, second, i as u32), first, time, [ip, ip]));
        }
        assert!(!book.add(([8; 20], [7; 20], 1), [8; 20], time, [ip, ip]));
        assert_eq!(book.ip_totals.get(&ip).copied(), Some(MAX_ROUTES_PER_IP));
    }

    fn start_relay() -> (std::net::SocketAddr, Arc<Mutex<Relay>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = Arc::new(Mutex::new(Relay::default()));
        let server = Arc::clone(&relay);
        thread::spawn(move || {
            let sessions = Arc::new(ConnectionBudget::default());
            let weak = Arc::downgrade(&server);
            thread::spawn(move || {
                while let Some(relay) = weak.upgrade() {
                    relay.lock().unwrap().expire();
                    drop(relay);
                    thread::sleep(Duration::from_millis(50));
                }
            });
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let ip = canonical_address(stream.peer_addr().unwrap()).ip();
                let Some(permit) = sessions.acquire(ip, MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP)
                else {
                    continue;
                };
                let relay = Arc::clone(&server);
                thread::spawn(move || {
                    let _permit = permit;
                    let _ = serve_connection(stream, &relay);
                });
            }
        });
        (addr, relay)
    }

    fn connect_peer(addr: std::net::SocketAddr, peer: PeerId) -> TcpStream {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        Frame {
            op: REGISTER,
            peer,
            conn: 0,
            payload: Vec::new(),
        }
        .send(&mut stream)
        .unwrap();
        stream
    }

    fn send_frame(stream: &mut TcpStream, op: u8, peer: PeerId, conn: u32, payload: &[u8]) {
        Frame {
            op,
            peer,
            conn,
            payload: payload.to_vec(),
        }
        .send(stream)
        .unwrap();
    }

    fn read_frame(stream: &mut TcpStream) -> Frame {
        Frame::read(stream).unwrap()
    }

    fn wait_until(mut predicate: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if predicate() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("condition did not become true");
    }

    #[test]
    fn active_register_cannot_hijack_peer_or_inherit_routes() {
        let (addr, relay) = start_relay();
        let victim = [0x11; 20];
        let other = [0x22; 20];
        let mut victim_sock = connect_peer(addr, victim);
        let mut other_sock = connect_peer(addr, other);
        wait_until(|| relay.lock().unwrap().peers.len() == 2);
        send_frame(&mut other_sock, CONNECT, victim, 7, &[]);
        let incoming = read_frame(&mut victim_sock);
        assert_eq!(
            (incoming.op, incoming.peer, incoming.conn),
            (CONNECT, other, 7)
        );
        send_frame(&mut victim_sock, ACCEPT, other, 7, &[]);
        let accepted = read_frame(&mut other_sock);
        assert_eq!((accepted.op, accepted.conn), (ACCEPT, 7));

        let mut attacker = TcpStream::connect(addr).unwrap();
        attacker
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        Frame {
            op: REGISTER,
            peer: victim,
            conn: 0,
            payload: Vec::new(),
        }
        .send(&mut attacker)
        .unwrap();
        let mut buf = [0; 1];
        assert!(attacker.read(&mut buf).is_err() || buf == [0]);
        send_frame(&mut other_sock, DATA, victim, 7, b"still-here");
        let data = read_frame(&mut victim_sock);
        assert_eq!(data.payload, b"still-here");
        assert!(relay.lock().unwrap().peers.contains_key(&victim));
        assert_eq!(relay.lock().unwrap().routes.entries.len(), 1);
    }

    #[test]
    fn replacing_a_dead_registration_tears_down_old_routes() {
        let (addr, relay) = start_relay();
        let victim = [0x31; 20];
        let other = [0x32; 20];
        let mut victim_sock = connect_peer(addr, victim);
        let mut other_sock = connect_peer(addr, other);
        wait_until(|| relay.lock().unwrap().peers.len() == 2);
        send_frame(&mut other_sock, CONNECT, victim, 9, &[]);
        let _ = read_frame(&mut victim_sock);
        send_frame(&mut victim_sock, ACCEPT, other, 9, &[]);
        let _ = read_frame(&mut other_sock);
        victim_sock.shutdown(std::net::Shutdown::Both).unwrap();
        wait_until(|| !relay.lock().unwrap().peers.contains_key(&victim));
        let closed = read_frame(&mut other_sock);
        assert_eq!((closed.op, closed.peer, closed.conn), (CLOSE, victim, 9));
        assert!(relay.lock().unwrap().routes.entries.is_empty());

        let mut replacement = connect_peer(addr, victim);
        wait_until(|| relay.lock().unwrap().peers.contains_key(&victim));
        send_frame(&mut other_sock, DATA, victim, 9, b"stale");
        let reply = read_frame(&mut other_sock);
        assert_eq!((reply.op, reply.conn), (CLOSE, 9));
        replacement
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert!(Frame::read(&mut replacement).is_err());
    }

    #[test]
    fn half_open_connect_expires_and_releases_quota() {
        let (addr, relay) = start_relay();
        let left = [0x41; 20];
        let right = [0x42; 20];
        let mut left_sock = connect_peer(addr, left);
        let mut right_sock = connect_peer(addr, right);
        wait_until(|| relay.lock().unwrap().peers.len() == 2);
        send_frame(&mut left_sock, CONNECT, right, 3, &[]);
        let incoming = read_frame(&mut right_sock);
        assert_eq!(incoming.op, CONNECT);
        wait_until(|| relay.lock().unwrap().routes.entries.len() == 1);
        thread::sleep(ROUTE_TTL + Duration::from_millis(200));
        wait_until(|| relay.lock().unwrap().routes.entries.is_empty());
        let closed_left = read_frame(&mut left_sock);
        let closed_right = read_frame(&mut right_sock);
        assert_eq!(closed_left.op, CLOSE);
        assert_eq!(closed_right.op, CLOSE);
        send_frame(&mut left_sock, CONNECT, right, 4, &[]);
        wait_until(|| relay.lock().unwrap().routes.entries.len() == 1);
    }

    #[test]
    fn write_error_closes_the_affected_connection() {
        let (addr, relay) = start_relay();
        let left = [0x51; 20];
        let right = [0x52; 20];
        let mut left_sock = connect_peer(addr, left);
        let right_sock = connect_peer(addr, right);
        wait_until(|| relay.lock().unwrap().peers.len() == 2);
        send_frame(&mut left_sock, CONNECT, right, 5, &[]);
        wait_until(|| relay.lock().unwrap().routes.entries.len() == 1);
        drop(right_sock);
        wait_until(|| !relay.lock().unwrap().peers.contains_key(&right));
        send_frame(&mut left_sock, DATA, right, 5, b"after-close");
        let closed = read_frame(&mut left_sock);
        assert_eq!((closed.op, closed.conn), (CLOSE, 5));
    }
}
