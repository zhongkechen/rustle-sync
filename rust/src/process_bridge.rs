// SPDX-License-Identifier: MPL-2.0

//! Transport bytes between a private socket pair and a child with piped stdio.
//! The socket retains normal read/write deadlines on each supported host.

use crate::bridge_stream::{self, BridgeStream};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);
const CANCEL_POLL: Duration = Duration::from_millis(250);

pub(crate) struct ProcessBridge {
    pub(crate) socket: BridgeStream,
    outgoing: BridgeStream,
    cancelled: Arc<AtomicBool>,
    closed: bool,
    process: Child,
    workers: Vec<JoinHandle<()>>,
}

impl ProcessBridge {
    pub(crate) fn spawn(command: &mut Command) -> io::Result<Self> {
        let (socket, outgoing) = bridge_stream::pair()?;
        outgoing.set_read_timeout(Some(CANCEL_POLL))?;
        outgoing.set_write_timeout(Some(CANCEL_POLL))?;
        let mut incoming = outgoing.try_clone()?;
        let cancel_handle = outgoing.try_clone()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let process = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // Own the child immediately: any subsequent pipe/worker setup failure
        // must follow the same cancellation path as an established bridge.
        let mut bridge = Self {
            socket,
            outgoing: cancel_handle,
            cancelled: Arc::clone(&cancelled),
            closed: false,
            process,
            workers: Vec::with_capacity(2),
        };
        let stdin = bridge
            .process
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("bridge child did not open stdin"))?;
        let stdout = bridge
            .process
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("bridge child did not open stdout"))?;
        let to_child_cancelled = Arc::clone(&cancelled);
        bridge.workers.push(thread::Builder::new().spawn(move || {
            // EOF in this direction drops stdin without discarding any
            // response that the child is still writing.
            if forward_from_socket(&outgoing, stdin, &to_child_cancelled).is_err() {
                to_child_cancelled.store(true, Ordering::Release);
                let _ = outgoing.shutdown(Shutdown::Both);
            }
        })?);
        let from_child_cancelled = Arc::clone(&cancelled);
        bridge.workers.push(thread::Builder::new().spawn(move || {
            if forward_to_socket(stdout, &mut incoming, &from_child_cancelled).is_err() {
                from_child_cancelled.store(true, Ordering::Release);
                let _ = incoming.shutdown(Shutdown::Both);
            } else {
                let _ = incoming.shutdown(Shutdown::Write);
            }
        })?);
        Ok(bridge)
    }

    // The bridge owns exactly the direct child. Reap it before joining its
    // pipe workers, and shut down both sockets first to wake blocked socket
    // reads/writes. Stop waiting if an external descendant retained a pipe.
    pub(crate) fn close(&mut self) -> io::Result<ExitStatus> {
        self.closed = true;
        self.cancelled.store(true, Ordering::Release);
        let _ = self.socket.shutdown(Shutdown::Both);
        let _ = self.outgoing.shutdown(Shutdown::Both);
        if self.process.try_wait()?.is_none() {
            if let Err(error) = self.process.kill() {
                // It may have exited naturally between try_wait and kill.
                if self.process.try_wait()?.is_none() {
                    return Err(error);
                }
            }
        }
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        let status = loop {
            if let Some(status) = self.process.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "bridge child did not exit",
                ));
            }
            thread::sleep(Duration::from_millis(5));
        };
        for worker in self.workers.drain(..) {
            while !worker.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "bridge pipe did not close",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            worker
                .join()
                .map_err(|_| io::Error::other("bridge worker panicked"))?;
        }
        Ok(status)
    }
}

fn is_poll_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn forward_from_socket(
    mut source: impl Read,
    mut destination: impl Write,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    // Keep stdio transfers in userspace on kernels where splice between a
    // Unix socket and a child pipe stalls the attached stream.
    let mut buffer = [0; 16 * 1024];
    while !cancelled.load(Ordering::Acquire) {
        match source.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(size) => {
                let mut pending = &buffer[..size];
                while !pending.is_empty() && !cancelled.load(Ordering::Acquire) {
                    match destination.write(pending) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(written) => pending = &pending[written..],
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted || is_poll_timeout(&error) => {
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn forward_to_socket(
    mut source: impl Read,
    mut destination: impl Write,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    while !cancelled.load(Ordering::Acquire) {
        match source.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(size) => {
                let mut pending = &buffer[..size];
                while !pending.is_empty() && !cancelled.load(Ordering::Acquire) {
                    match destination.write(pending) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(written) => pending = &pending[written..],
                        Err(error)
                            if error.kind() == io::ErrorKind::Interrupted
                                || is_poll_timeout(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl Drop for ProcessBridge {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.close();
        }
    }
}
