// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

use anyhow::{ensure, Result};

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
    fn read(socket: &mut TcpStream) -> Result<Self> {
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

    fn send(&self, socket: &mut TcpStream) -> Result<()> {
        let mut bytes = Vec::with_capacity(HEADER + self.payload.len());
        bytes.extend(((HEADER + self.payload.len()) as u16).to_be_bytes());
        bytes.extend([1, self.op]);
        bytes.extend([0; 6]);
        bytes.extend(self.peer);
        bytes.extend(self.conn.to_be_bytes());
        bytes.extend(&self.payload);
        socket.write_all(&bytes)?;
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

type Writer = Arc<Mutex<TcpStream>>;
type Route = (PeerId, PeerId, u32);

#[derive(Default)]
struct Relay {
    peers: BTreeMap<PeerId, Writer>,
    routes: BTreeMap<Route, (PeerId, bool)>,
}

impl Relay {
    fn route(&mut self, local: PeerId, frame: &Frame) -> Option<Writer> {
        let remote = frame.peer;
        if remote == local {
            return None;
        }
        let target = Arc::clone(self.peers.get(&remote)?);
        let route = (local.min(remote), local.max(remote), frame.conn);
        match frame.op {
            CONNECT if self.routes.len() < 4096 && !self.routes.contains_key(&route) => {
                self.routes.insert(route, (local, false));
            }
            ACCEPT if self.routes.get(&route) == Some(&(remote, false)) => {
                self.routes.insert(route, (remote, true));
            }
            DATA if self
                .routes
                .get(&route)
                .is_some_and(|(_, accepted)| *accepted) => {}
            CLOSE if self.routes.remove(&route).is_some() => {}
            _ => return None,
        }
        Some(target)
    }
}

pub(crate) fn serve(listener: TcpListener) -> Result<()> {
    let sessions = Arc::new(AtomicUsize::new(0));
    let relay = Arc::new(Mutex::new(Relay::default()));
    for stream in listener.incoming() {
        let stream = stream?;
        if sessions.fetch_add(1, Ordering::AcqRel) >= 1024 {
            sessions.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let relay = Arc::clone(&relay);
        let sessions = Arc::clone(&sessions);
        thread::spawn(move || {
            let _ = serve_connection(stream, &relay);
            sessions.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

fn serve_connection(mut socket: TcpStream, relay: &Mutex<Relay>) -> Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(15)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.set_nodelay(true)?;
    let registration = Frame::read(&mut socket)?;
    ensure!(
        registration.op == REGISTER && registration.payload.is_empty(),
        "expected relay registration"
    );
    let writer = Arc::new(Mutex::new(socket.try_clone()?));
    let peer = registration.peer;
    let previous = relay
        .lock()
        .unwrap()
        .peers
        .insert(peer, Arc::clone(&writer));
    if let Some(previous) = previous {
        let _ = previous.lock().unwrap().shutdown(Shutdown::Both);
    }
    socket.set_read_timeout(None)?;
    let result = loop {
        let incoming = match Frame::read(&mut socket) {
            Ok(frame) => frame,
            Err(error) => break Err(error),
        };
        let target = relay.lock().unwrap().route(peer, &incoming);
        let remote = incoming.peer;
        let id = incoming.conn;
        let op = incoming.op;
        let sent = target.is_some_and(|target| {
            Frame { peer, ..incoming }
                .send(&mut target.lock().unwrap())
                .is_ok()
        });
        if !sent && op != CLOSE {
            if let Err(error) = Frame::close(remote, id).send(&mut writer.lock().unwrap()) {
                break Err(error);
            }
        }
    };
    let mut peers = relay.lock().unwrap();
    let mut close = Vec::new();
    if peers
        .peers
        .get(&peer)
        .is_some_and(|current| Arc::ptr_eq(current, &writer))
    {
        peers.peers.remove(&peer);
        peers.routes.retain(|&(first, second, id), _| {
            if first == peer || second == peer {
                close.push((if first == peer { second } else { first }, id));
                false
            } else {
                true
            }
        });
    }
    let close: Vec<_> = close
        .into_iter()
        .filter_map(|(remote, id)| {
            peers
                .peers
                .get(&remote)
                .map(|target| (Arc::clone(target), id))
        })
        .collect();
    drop(peers);
    for (target, id) in close {
        let _ = Frame::close(peer, id).send(&mut target.lock().unwrap());
    }
    result
}
