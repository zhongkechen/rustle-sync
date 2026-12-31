// SPDX-License-Identifier: MPL-2.0

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

use crate::process_bridge::ProcessBridge;

use anyhow::{ensure, Context, Result};

pub(crate) struct DockerStream {
    pub(crate) bridge: ProcessBridge,
    pub(crate) address: SocketAddr,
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
        let bridge = ProcessBridge::spawn(Command::new("docker").args([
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
        ]))?;
        Ok(Self { bridge, address })
    }
}
