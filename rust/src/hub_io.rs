// SPDX-License-Identifier: MPL-2.0

//! Admission and serialized, bounded output for self-hosted services.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, SyncSender},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

#[cfg(test)]
use crate::bridge_stream;
use crate::bridge_stream::BridgeStream;
use crate::wire::Stream;

#[derive(Default)]
pub(crate) struct ConnectionBudget(Mutex<(usize, BTreeMap<IpAddr, usize>)>);

impl ConnectionBudget {
    pub(crate) fn acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        total_limit: usize,
        ip_limit: usize,
    ) -> Option<Permit> {
        let mut counts = self.0.lock().unwrap();
        if counts.0 >= total_limit || counts.1.get(&ip).copied().unwrap_or_default() >= ip_limit {
            return None;
        }
        counts.0 += 1;
        *counts.1.entry(ip).or_default() += 1;
        Some(Permit(Arc::clone(self), ip))
    }
}

pub(crate) struct Permit(Arc<ConnectionBudget>, IpAddr);

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.0 .0.lock().unwrap();
        counts.0 -= 1;
        let count = counts
            .1
            .get_mut(&self.1)
            .expect("active service connection");
        *count -= 1;
        if *count == 0 {
            counts.1.remove(&self.1);
        }
    }
}

enum ControlSocket {
    Tcp(TcpStream),
    Bridge(BridgeStream),
}

struct Control {
    stopped: AtomicBool,
    socket: ControlSocket,
}

impl Control {
    fn close(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            let _ = match &self.socket {
                ControlSocket::Tcp(socket) => socket.shutdown(Shutdown::Both),
                ControlSocket::Bridge(socket) => socket.shutdown(Shutdown::Both),
            };
        }
    }
}

pub(crate) struct Output {
    queue: SyncSender<Vec<u8>>,
    control: Arc<Control>,
}

impl Output {
    pub(crate) fn start(mut writer: Stream, limit: usize) -> io::Result<Arc<Self>> {
        let socket = match &writer {
            Stream::Tcp(socket) => ControlSocket::Tcp(socket.try_clone()?),
            Stream::Utp(socket, _) => ControlSocket::Bridge(socket.try_clone()?),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported Hub stream",
                ))
            }
        };
        let control = Arc::new(Control {
            stopped: AtomicBool::new(false),
            socket,
        });
        let (queue, pending) = mpsc::sync_channel::<Vec<u8>>(limit);
        let owner = Arc::clone(&control);
        thread::Builder::new()
            .name("rustle-hub-output".into())
            .spawn(move || {
                while !owner.stopped.load(Ordering::Acquire) {
                    match pending.recv_timeout(Duration::from_secs(1)) {
                        Ok(packet) => {
                            if writer.write_all(&packet).is_err() {
                                // A partial write invalidates the entire ordered stream.
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                owner.close();
            })?;
        Ok(Arc::new(Self { queue, control }))
    }

    pub(crate) fn send(&self, packet: Vec<u8>) -> bool {
        if self.control.stopped.load(Ordering::Acquire) {
            return false;
        }
        if self.queue.try_send(packet).is_ok() {
            return true;
        }
        self.close();
        false
    }

    pub(crate) fn close(&self) {
        self.control.close();
    }
}

pub(crate) fn keepalive(socket: &TcpStream) {
    use rustix::net::sockopt;
    let _ = sockopt::set_socket_keepalive(socket, true);
    let _ = sockopt::set_tcp_keepidle(socket, Duration::from_secs(120));
    let _ = sockopt::set_tcp_keepintvl(socket, Duration::from_secs(15));
    let _ = sockopt::set_tcp_keepcnt(socket, 3);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_output_writer_preserves_normal_record_order() -> io::Result<()> {
        use std::io::Read;
        let (output, mut input) = bridge_stream::pair()?;
        input.set_read_timeout(Some(Duration::from_secs(1)))?;
        let output = Output::start(Stream::Utp(output, "127.0.0.1:1234".parse().unwrap()), 8)?;
        assert!(output.send(b"first".to_vec()));
        assert!(output.send(b"second".to_vec()));
        let mut bytes = [0; 11];
        input.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"firstsecond");
        output.close();
        Ok(())
    }

    #[test]
    fn write_failure_closes_the_output_stream() -> io::Result<()> {
        let (output, input) = bridge_stream::pair()?;
        drop(input);
        let output = Output::start(Stream::Utp(output, "127.0.0.1:1234".parse().unwrap()), 8)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let _ = output.send(b"closed".to_vec());
        while std::time::Instant::now() < deadline {
            if !output.send(b"again".to_vec()) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("output stayed open after a write failure");
    }

    #[test]
    fn connection_budget_reuses_released_capacity() {
        let budget = Arc::new(ConnectionBudget::default());
        let a = "127.0.0.1".parse().unwrap();
        let b = "::1".parse().unwrap();
        let one = budget.acquire(a, 2, 1).unwrap();
        let two = budget.acquire(b, 2, 1).unwrap();
        assert!(budget.acquire(a, 2, 1).is_none());
        drop(one);
        assert!(budget.acquire(a, 2, 1).is_some());
        drop(two);
    }
}
