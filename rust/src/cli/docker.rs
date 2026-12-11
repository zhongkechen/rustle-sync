// SPDX-License-Identifier: MPL-2.0

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::thread;

use anyhow::{ensure, Context, Result};

pub(crate) struct DockerStream {
    pub(crate) socket: UnixStream,
    pub(crate) address: SocketAddr,
    process: Child,
}

impl DockerStream {
    pub(super) fn connect(network: &str, address: &str) -> Result<Self> {
        ensure!(!network.is_empty(), "Docker network is empty");
        let result = Command::new("docker")
            .args([
                "network",
                "inspect",
                "--format",
                "{{.Internal}}",
                "--",
                network,
            ])
            .output()?;
        ensure!(
            result.status.success() && std::str::from_utf8(&result.stdout)?.trim() == "true",
            "the Docker relay requires an internal network"
        );
        let normalized = crate::links::valid_hosts([address.to_owned()])?;
        let (host, port) = normalized
            .first()
            .and_then(|value| value.rsplit_once(':'))
            .context("invalid Docker peer address")?;
        let host = host.trim_matches(['[', ']']);
        let address = SocketAddr::new(
            host.parse::<IpAddr>()
                .unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
            port.parse()?,
        );
        let (socket, outgoing) = UnixStream::pair()?;
        let incoming = outgoing.try_clone()?;
        let mut process = Command::new("docker")
            .args([
                "run",
                "-i",
                "--rm",
                "--pull=never",
                "--network",
                network,
                "ubuntu:24.04",
                "bash",
                "-c",
                "exec 3<>/dev/tcp/$1/$2; cat <&3 & cat >&3",
                "relay",
                host,
                port,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdin = process.stdin.take().context("Docker did not open stdin")?;
        let stdout = process
            .stdout
            .take()
            .context("Docker did not open stdout")?;
        thread::spawn(move || {
            let _ = forward(outgoing, stdin);
        });
        thread::spawn(move || {
            let _ = forward(stdout, &incoming);
            let _ = incoming.shutdown(Shutdown::Write);
        });
        Ok(Self {
            socket,
            address,
            process,
        })
    }
}

fn forward(mut source: impl Read, mut destination: impl Write) -> io::Result<()> {
    // Keep container stdio transfers in userspace on kernels where splice
    // between a Unix socket and a child pipe stalls the attached stream.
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

impl Drop for DockerStream {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
        if self.process.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.process.kill();
        }
        let _ = self.process.wait();
    }
}
