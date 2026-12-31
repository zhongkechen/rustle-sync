// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, SyncSender},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use crate::bridge_stream::{self, BridgeStream};
use crate::crypto::random;
use crate::tracker::{self, Endpoint};
use crate::wire::{PeerId, Stream};

use super::{Frame, ACCEPT, CLOSE, CONNECT, DATA, MAX_PAYLOAD, REGISTER};

type ChannelId = (PeerId, u32);
pub(super) type Incoming = Arc<dyn Fn(Stream, PeerId) + Send + Sync>;

struct Channel {
    bridge: BridgeStream,
    accept: Option<SyncSender<bool>>,
    delivery: SyncSender<Vec<u8>>,
}

pub(crate) struct Client {
    endpoint: SocketAddr,
    writer: Mutex<TcpStream>,
    closed: AtomicBool,
    channels: Mutex<BTreeMap<ChannelId, Channel>>,
}

impl Client {
    pub(crate) fn register(
        endpoint: &Endpoint,
        local: PeerId,
        incoming: Incoming,
    ) -> Result<Arc<Self>> {
        let mut socket = tracker::connect(endpoint)?;
        let address = socket.peer_addr()?;
        socket.set_read_timeout(None)?;
        Frame {
            op: REGISTER,
            peer: local,
            conn: 0,
            payload: Vec::new(),
        }
        .send(&mut socket)?;
        let client = Arc::new(Self {
            endpoint: address,
            writer: Mutex::new(socket.try_clone()?),
            closed: AtomicBool::new(false),
            channels: Mutex::new(BTreeMap::new()),
        });
        let reader = Arc::clone(&client);
        thread::spawn(move || {
            while let Ok(frame) = Frame::read(&mut socket) {
                reader.dispatch(frame, &incoming);
            }
            reader.shutdown();
        });
        Ok(client)
    }

    pub(crate) fn alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.writer.lock().unwrap().shutdown(Shutdown::Both);
        let mut channels = self.channels.lock().unwrap();
        for channel in std::mem::take(&mut *channels).into_values() {
            let _ = channel.bridge.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn connect(self: &Arc<Self>, peer: PeerId) -> Result<Stream> {
        let id = (peer, u32::from_be_bytes(random()));
        let (signal, accepted) = mpsc::sync_channel(1);
        let app = self.channel(id, Some(signal))?;
        if self.send(CONNECT, id, Vec::new()).is_ok()
            && accepted
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or(false)
        {
            Ok(app)
        } else {
            self.close(id, true);
            bail!("peer did not accept relay connection")
        }
    }

    fn send(&self, op: u8, (peer, conn): ChannelId, payload: Vec<u8>) -> Result<()> {
        ensure!(self.alive(), "relay connection is closed");
        Frame {
            op,
            peer,
            conn,
            payload,
        }
        .send(&mut self.writer.lock().unwrap())
    }

    fn close(&self, id: ChannelId, notify: bool) {
        let channel = self.channels.lock().unwrap().remove(&id);
        if let Some(channel) = channel {
            let _ = channel.bridge.shutdown(if notify {
                Shutdown::Both
            } else {
                Shutdown::Read
            });
            if notify {
                let _ = self.send(CLOSE, id, Vec::new());
            }
        }
    }

    fn channel(
        self: &Arc<Self>,
        id: ChannelId,
        accept: Option<SyncSender<bool>>,
    ) -> Result<Stream> {
        let mut channels = self.channels.lock().unwrap();
        ensure!(
            self.alive() && channels.len() < 32 && !channels.contains_key(&id),
            "relay channel unavailable"
        );
        let (app, mut bridge) = bridge_stream::pair()?;
        bridge.set_write_timeout(Some(Duration::from_secs(15)))?;
        let mut outbound = bridge.try_clone()?;
        let (delivery, queue) = mpsc::sync_channel::<Vec<u8>>(256);
        channels.insert(
            id,
            Channel {
                bridge: bridge.try_clone()?,
                accept,
                delivery,
            },
        );
        drop(channels);
        let client = Arc::clone(self);
        thread::spawn(move || {
            for message in queue {
                if bridge.write_all(&message).is_err() {
                    client.close(id, true);
                    break;
                }
            }
            let _ = bridge.shutdown(Shutdown::Write);
        });
        let client = Arc::clone(self);
        thread::spawn(move || {
            let mut data = [0; MAX_PAYLOAD];
            while let Ok(length) = outbound.read(&mut data) {
                if length == 0 || client.send(DATA, id, data[..length].to_vec()).is_err() {
                    break;
                }
            }
            client.close(id, true);
        });
        Ok(Stream::Relayed(app, self.endpoint))
    }

    fn dispatch(self: &Arc<Self>, frame: Frame, incoming: &Incoming) {
        let id = (frame.peer, frame.conn);
        match frame.op {
            CONNECT if frame.payload.is_empty() => {
                let result = self.channel(id, None).and_then(|app| {
                    self.send(ACCEPT, id, Vec::new())?;
                    let incoming = Arc::clone(incoming);
                    thread::spawn(move || incoming(app, id.0));
                    Ok(())
                });
                if result.is_err() {
                    let _ = self.send(CLOSE, id, Vec::new());
                }
            }
            ACCEPT => {
                if let Some(signal) = self
                    .channels
                    .lock()
                    .unwrap()
                    .get_mut(&id)
                    .and_then(|channel| channel.accept.take())
                {
                    let _ = signal.try_send(true);
                }
            }
            DATA => {
                let result = self
                    .channels
                    .lock()
                    .unwrap()
                    .get(&id)
                    .context("unknown relay channel")
                    .and_then(|channel| {
                        channel
                            .delivery
                            .try_send(frame.payload)
                            .context("relay channel queue full")
                    });
                if result.is_err() {
                    self.close(id, true);
                }
            }
            CLOSE => self.close(id, false),
            _ => {}
        }
    }
}
