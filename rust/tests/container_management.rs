// SPDX-License-Identifier: MPL-2.0

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn local_non_loopback_ipv4() -> Ipv4Addr {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("1.1.1.1:80").unwrap();
    match socket.local_addr().unwrap().ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
        other => panic!("expected a non-loopback IPv4 address, got {other}"),
    }
}

fn announced_http_port(log: &str) -> Option<u16> {
    let (_, http) = log.split_inclusive('\n').find_map(|line| {
        line.strip_suffix('\n')?
            .strip_prefix("Rustle Sync listening for peers at ")
            .and_then(|line| line.split_once(" and management requests at "))
    })?;
    let http: SocketAddr = http.parse().ok()?;
    (http.port() != 0).then_some(http.port())
}

struct Daemon {
    child: Child,
    http_port: u16,
    _root: tempfile::TempDir,
}

impl Daemon {
    fn start(container: bool, http: &str) -> Result<Self, String> {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.json");
        fs::write(
            &config,
            format!(
                r#"{{"directory_root":"{root}","lan_discovery":false,"enable_dht":false,"enable_utp":false,"use_upnp":false}}"#,
                root = root.path().display()
            ),
        )
        .unwrap();
        let log = root.path().join("startup.log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustle-sync"));
        command
            .args([
                "serve",
                "--config",
                config.to_str().unwrap(),
                "--storage",
                root.path().join("state").to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--http",
                http,
            ])
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap());
        if container {
            command.env("RUSTLE_SYNC_CONTAINER", "1");
        } else {
            command.env_remove("RUSTLE_SYNC_CONTAINER");
        }
        let child = command.spawn().unwrap();
        let mut daemon = Self {
            child,
            http_port: 0,
            _root: root,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = daemon.child.try_wait().unwrap() {
                let output = fs::read_to_string(&log).unwrap_or_default();
                return Err(format!("daemon exited {status}: {output}"));
            }
            if let Ok(output) = fs::read_to_string(&log) {
                if let Some(port) = announced_http_port(&output) {
                    daemon.http_port = port;
                    return Ok(daemon);
                }
            }
            if Instant::now() > deadline {
                let _ = daemon.child.kill();
                let output = fs::read_to_string(&log).unwrap_or_default();
                return Err(format!("daemon did not announce management port: {output}"));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn get(&self, address: SocketAddr, host: &str, path: &str) -> String {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        body
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn passwordless_non_loopback_management_requires_container_mode() {
    let error = match Daemon::start(false, "0.0.0.0:0") {
        Ok(_) => panic!("passwordless non-loopback management started without container mode"),
        Err(error) => error,
    };
    assert!(
        error.contains("non-loopback HTTP listener requires credentials"),
        "{error}"
    );
}

#[test]
fn passwordless_loopback_management_accepts_host_127_0_0_1() {
    let daemon = Daemon::start(true, "127.0.0.1:0").unwrap();
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, daemon.http_port));
    let folders = daemon.get(local, "127.0.0.1", "/api/v2/folders");
    assert!(folders.starts_with("HTTP/1.1 200"), "{folders}");
    assert!(folders.contains("\"folders\""), "{folders}");
}

#[test]
fn container_mode_allows_passwordless_management_from_docker_forwarded_clients() {
    let daemon = Daemon::start(true, "0.0.0.0:0").unwrap();
    let remote = SocketAddr::from((local_non_loopback_ipv4(), daemon.http_port));
    let folders = daemon.get(remote, "127.0.0.1", "/api/v2/folders");
    assert!(folders.starts_with("HTTP/1.1 200"), "{folders}");
    assert!(folders.contains("\"folders\""), "{folders}");
    let denied = daemon.get(remote, &remote.ip().to_string(), "/api/v2/folders");
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
}
