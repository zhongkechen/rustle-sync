// SPDX-License-Identifier: MPL-2.0

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const AUTH: &str = "Basic YWRtaW46Zml4dHVyZS1wYXNzd29yZA==";

// Ask the daemon to bind its listeners itself. Releasing a test-selected
// ephemeral port before spawn allows another daemon to take it.
fn announced_http_port(log: &str) -> Option<u16> {
    let (peer, http) = log.split_inclusive('\n').find_map(|line| {
        line.strip_suffix('\n')?
            .strip_prefix("Rustle Sync listening for peers at ")
            .and_then(|line| line.split_once(" and management requests at "))
    })?;
    let peer: SocketAddr = peer.parse().ok()?;
    let http: SocketAddr = http.parse().ok()?;
    if peer.ip() != Ipv4Addr::LOCALHOST
        || http.ip() != Ipv4Addr::LOCALHOST
        || peer.port() == 0
        || http.port() == 0
        || peer.port() == http.port()
    {
        return None;
    }
    Some(http.port())
}

#[test]
fn announced_http_port_requires_distinct_bound_ipv4_loopback_endpoints() {
    let line = |peer, http| {
        format!("Rustle Sync listening for peers at {peer} and management requests at {http}\n")
    };
    assert_eq!(
        announced_http_port(&line("127.0.0.1:34567", "127.0.0.1:34568")),
        Some(34568)
    );
    for (peer, http) in [
        ("127.0.0.1:34567", "127.0.0.1:34567"),
        ("127.0.0.1:0", "127.0.0.1:34568"),
        ("127.0.0.1:34567", "127.0.0.1:0"),
        ("0.0.0.0:34567", "127.0.0.1:34568"),
        ("127.0.0.1:34567", "[::1]:34568"),
        ("127.0.0.1:34567", "127.0.0.1:"),
    ] {
        assert_eq!(announced_http_port(&line(peer, http)), None);
    }
    assert_eq!(announced_http_port("not ready"), None);
    assert_eq!(
        announced_http_port(line("127.0.0.1:34567", "127.0.0.1:34568").trim_end()),
        None
    );
}

struct Daemon {
    child: Child,
    http_port: u16,
    _root: tempfile::TempDir,
}

impl Daemon {
    fn start() -> Self {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.json");
        fs::write(
            &config,
            format!(
                r#"{{"directory_root":"{root}","lan_discovery":false,"enable_dht":false,"enable_utp":false,"use_upnp":false,"webui":{{"login":"admin","password":"fixture-password"}}}}"#,
                root = root.path().display()
            ),
        )
        .unwrap();
        let log = root.path().join("startup.log");
        let child = Command::new(env!("CARGO_BIN_EXE_rustle-sync"))
            .args([
                "serve",
                "--config",
                config.to_str().unwrap(),
                "--storage",
                root.path().join("state").to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--http",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        // Own the child before checking readiness, including early exits.
        let mut daemon = Self {
            child,
            http_port: 0,
            _root: root,
        };
        daemon.wait_ready(&log);
        daemon
    }

    fn wait_ready(&mut self, log: &std::path::Path) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            let startup = fs::read_to_string(log).unwrap();
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("daemon exited before management readiness ({status}): {startup}");
            }
            if let Some(port) = announced_http_port(&startup) {
                self.http_port = port;
                if http_exchange(self.http_port, "GET", "/api/v2/client", "", "")
                    .is_ok_and(|response| response.starts_with("HTTP/1.1 200"))
                {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "management listener did not become ready: {}",
            fs::read_to_string(log).unwrap()
        );
    }

    fn terminate(&mut self) {
        let pid = self.child.id().to_string();
        let _ = Command::new("kill").args(["-TERM", &pid]).status();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_exchange(
    port: u16,
    method: &str,
    path: &str,
    extra: &str,
    body: &str,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {AUTH}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

#[test]
fn stalled_management_client_does_not_block_requests_or_shutdown() {
    let mut daemon = Daemon::start();
    let idle = TcpStream::connect(("127.0.0.1", daemon.http_port)).unwrap();
    let mut stalled = TcpStream::connect(("127.0.0.1", daemon.http_port)).unwrap();
    stalled
        .write_all(b"PATCH /api/v2/client HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
        .unwrap();
    let response = http_exchange(daemon.http_port, "GET", "/api/v2/client", "", "").unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let started = Instant::now();
    daemon.terminate();
    let status = daemon.child.wait().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(started.elapsed() < Duration::from_secs(6), "{status:?}");
    drop(idle);
    drop(stalled);
}

#[test]
fn encoded_and_form_event_polls_are_routed() {
    let daemon = Daemon::start();
    let token_page = http_exchange(daemon.http_port, "GET", "/gui/token.html", "", "").unwrap();
    assert!(token_page.starts_with("HTTP/1.1 200"), "{token_page}");
    let cookie = token_page
        .lines()
        .find_map(|line| {
            line.strip_prefix("Set-Cookie: ")
                .or_else(|| line.strip_prefix("set-cookie: "))
        })
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let token = token_page
        .split("hidden>")
        .nth(1)
        .and_then(|rest| rest.split('<').next())
        .unwrap();
    let encoded = http_exchange(
        daemon.http_port,
        "GET",
        &format!("/gui/?action=event%73&token={token}&timeout=0"),
        &format!("Cookie: {cookie}\r\n"),
        "",
    )
    .unwrap();
    assert!(encoded.starts_with("HTTP/1.1 200"), "{encoded}");
    let form = http_exchange(
        daemon.http_port,
        "POST",
        &format!("/gui/?token={token}&timeout=0"),
        &format!("Cookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n"),
        "action=events",
    )
    .unwrap();
    assert!(form.starts_with("HTTP/1.1 200"), "{form}");
}

#[test]
fn stalled_body_times_out_without_holding_the_listener() {
    let daemon = Daemon::start();
    let mut stalled = TcpStream::connect(("127.0.0.1", daemon.http_port)).unwrap();
    stalled
        .write_all(b"PATCH /api/v2/client HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2000\r\n\r\n")
        .unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let started = Instant::now();
    let mut buf = [0; 64];
    let _ = stalled.read(&mut buf);
    assert!(started.elapsed() < Duration::from_secs(7));
    let response = http_exchange(daemon.http_port, "GET", "/api/v2/client", "", "").unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}
