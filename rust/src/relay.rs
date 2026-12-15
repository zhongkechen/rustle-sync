// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::io;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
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
const ROUTE_TTL: Duration = Duration::from_secs(15);
const RECORD_TTL: Duration = Duration::from_secs(15);
type Route = (PeerId, PeerId, u32);

struct RouteState {
    initiator: PeerId,
    expiry: Option<Instant>,
}

#[derive(Default)]
struct Routes {
    entries: BTreeMap<Route, RouteState>,
    totals: BTreeMap<PeerId, usize>,
}

impl Routes {
    fn add(&mut self, route: Route, initiator: PeerId, now: Instant) -> bool {
        if self.entries.len() >= MAX_ROUTES
            || [route.0, route.1].iter().any(|peer| {
                self.totals.get(peer).copied().unwrap_or_default() >= MAX_ROUTES_PER_PEER
            })
            || self.entries.contains_key(&route)
        {
            return false;
        }
        for peer in [route.0, route.1] {
            *self.totals.entry(peer).or_default() += 1;
        }
        self.entries.insert(
            route,
            RouteState {
                initiator,
                expiry: Some(now + ROUTE_TTL),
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
        if self.entries.remove(&route).is_none() {
            return false;
        }
        for peer in [route.0, route.1] {
            let count = self.totals.get_mut(&peer).expect("route quota is tracked");
            *count -= 1;
            if *count == 0 {
                self.totals.remove(&peer);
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

#[derive(Default)]
struct Relay {
    peers: BTreeMap<PeerId, Arc<Output>>,
    routes: Routes,
}

impl Relay {
    fn forward(&mut self, local: PeerId, frame: Frame) {
        let remote = frame.peer;
        let id = frame.conn;
        let op = frame.op;
        let route = (local.min(remote), local.max(remote), id);
        let target = self.peers.get(&remote);
        let allowed = remote != local
            && target.is_some()
            && match op {
                CONNECT => self.routes.add(route, local, Instant::now()),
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
            if target.unwrap().send(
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
                sender.send(Frame::close(remote, id).encode());
            }
        }
    }

    fn expire(&mut self) {
        for (first, second, id) in self.routes.expired(Instant::now()) {
            self.routes.remove((first, second, id));
            for (local, remote) in [(first, second), (second, first)] {
                if let Some(target) = self.peers.get(&local) {
                    target.send(Frame::close(remote, id).encode());
                }
            }
        }
    }

    fn unregister(&mut self, peer: PeerId) {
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
                target.send(Frame::close(peer, id).encode());
            }
        }
    }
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
    let writer = {
        let mut state = relay.lock().unwrap();
        ensure!(
            !state.peers.contains_key(&peer),
            "relay registration is already active"
        );
        // Claim ownership once, until this connection and its route state
        // are cleaned up together. This is not authentication of vacant IDs.
        let writer = Output::start(socket.try_clone()?.into(), 256)?;
        state.peers.insert(peer, Arc::clone(&writer));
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
    relay.lock().unwrap().unregister(peer);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_book_releases_expired_and_closed_entries() {
        let left = [1; 20];
        let right = [2; 20];
        let route = (left, right, 7);
        let time = Instant::now();
        let mut book = Routes::default();
        assert!(book.add(route, left, time));
        assert!(book.expired(time).is_empty());
        assert_eq!(book.expired(time + ROUTE_TTL), [route]);
        assert!(book.remove(route));
        assert!(book.totals.is_empty());
        assert!(book.add(route, left, time));
        assert!(book.accept(route, left, time));
        assert!(book.expired(time + ROUTE_TTL).is_empty());
        assert!(book.remove(route));
        assert!(book.totals.is_empty());
    }
}
