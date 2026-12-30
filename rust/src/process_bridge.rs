// SPDX-License-Identifier: MPL-2.0

//! Transport bytes between a private socket pair and a child with piped stdio.
//! The socket retains normal read/write deadlines on each supported host.

use crate::bridge_stream::{self, BridgeStream};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct ProcessBridge {
    pub(crate) socket: BridgeStream,
    process: Child,
    workers: Vec<JoinHandle<()>>,
}

impl ProcessBridge {
    pub(crate) fn spawn(command: &mut Command) -> io::Result<Self> {
        let (socket, outgoing) = bridge_stream::pair()?;
        let mut incoming = outgoing.try_clone()?;
        let process = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // Own the child immediately: any subsequent pipe/worker setup failure
        // must follow the same cancellation path as an established bridge.
        let mut bridge = Self {
            socket,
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
        bridge.workers.push(thread::Builder::new().spawn(move || {
            // EOF in this direction drops stdin without discarding any
            // response that the child is still writing.
            if forward(&outgoing, stdin).is_err() {
                let _ = outgoing.shutdown(Shutdown::Both);
            }
        })?);
        bridge.workers.push(thread::Builder::new().spawn(move || {
            if forward(stdout, &mut incoming).is_err() {
                let _ = incoming.shutdown(Shutdown::Both);
            } else {
                let _ = incoming.shutdown(Shutdown::Write);
            }
        })?);
        Ok(bridge)
    }

    // The bridge owns exactly the direct child. Reap it before joining its
    // pipe workers, and shut down the socket first to wake blocked socket
    // reads/writes. Stop waiting if an external descendant retained a pipe.
    pub(crate) fn close(&mut self) -> io::Result<ExitStatus> {
        let _ = self.socket.shutdown(Shutdown::Both);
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

fn forward(mut source: impl Read, mut destination: impl Write) -> io::Result<()> {
    // Keep stdio transfers in userspace on kernels where splice between a
    // Unix socket and a child pipe stalls the attached stream.
    let mut buffer = [0; 16 * 1024];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(size) => destination.write_all(&buffer[..size])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

impl Drop for ProcessBridge {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
