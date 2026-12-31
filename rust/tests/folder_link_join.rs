// SPDX-License-Identifier: MPL-2.0

#![cfg(unix)]

//! HTTP API coverage for joining a folder from a browser link.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const LINK_URL: &str = "https://links.example.invalid/sharing/open/";

struct Daemon {
    child: Child,
    http: u16,
    peer: u16,
    root: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// The daemon binds both listeners itself, so there is no interval in which
// a "free" port can be taken by the other listener or an unrelated process.
fn announced_ports(log: &str) -> Option<(u16, u16)> {
    let (peer, http) = log.split_inclusive('\n').find_map(|line| {
        line.strip_suffix('\n')?
            .strip_prefix("Rustle Sync listening for peers at ")
            .and_then(|line| line.split_once(" and management requests at "))
    })?;
    let peer: SocketAddr = peer.parse().ok()?;
    let http: SocketAddr = http.parse().ok()?;
    if !peer.ip().is_loopback()
        || !http.ip().is_loopback()
        || peer.port() == 0
        || http.port() == 0
        || peer.port() == http.port()
    {
        return None;
    }
    Some((peer.port(), http.port()))
}

#[test]
fn announced_ports_requires_two_distinct_bound_loopback_endpoints() {
    let line = |peer, http| {
        format!("Rustle Sync listening for peers at {peer} and management requests at {http}\n")
    };
    assert_eq!(
        announced_ports(&line("127.0.0.1:34567", "127.0.0.1:34568")),
        Some((34567, 34568))
    );
    for (peer, http) in [
        ("127.0.0.1:34567", "127.0.0.1:34567"),
        ("127.0.0.1:0", "127.0.0.1:34568"),
        ("127.0.0.1:34567", "127.0.0.1:0"),
        ("0.0.0.0:34567", "127.0.0.1:34568"),
        ("127.0.0.1:34567", "127.0.0.1:"),
    ] {
        assert_eq!(announced_ports(&line(peer, http)), None);
    }
    assert_eq!(announced_ports("not ready"), None);
    assert_eq!(
        announced_ports(line("127.0.0.1:34567", "127.0.0.1:34568").trim_end()),
        None
    );
}

fn request(port: u16, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let payload = body.map(|value| value.to_string()).unwrap_or_default();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} /api/v2/{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, rest) = raw.split_once("\r\n\r\n").expect("HTTP response");
    let status = head
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let json = if rest.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(rest).unwrap_or(Value::Null)
    };
    (status, json)
}

fn data(port: u16, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, json) = request(port, method, path, body);
    assert_eq!(status, 200, "{method} {path} returned HTTP {status}");
    json.get("data").cloned().unwrap_or(Value::Null)
}

fn start_daemon(root: &Path, name: &str) -> Daemon {
    let storage = root.join(format!("{name}-state"));
    fs::create_dir_all(&storage).unwrap();
    let config = root.join(format!("{name}.json"));
    fs::write(
        &config,
        json!({
            "directory_root": root,
            "link_url": LINK_URL,
            "lan_discovery": false,
            "enable_dht": false,
            "enable_utp": false,
            "use_upnp": false,
            "folder_rescan_interval": 0.25,
        })
        .to_string(),
    )
    .unwrap();
    let log = root.join(format!("{name}-startup.log"));
    let child = Command::new(env!("CARGO_BIN_EXE_rustle-sync"))
        .args([
            "serve",
            "--config",
            config.to_str().unwrap(),
            "--storage",
            storage.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--http",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    // Own the child immediately so every failure (including startup) reaps it.
    let mut daemon = Daemon {
        child,
        http: 0,
        peer: 0,
        root: root.to_path_buf(),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let startup = fs::read_to_string(&log).unwrap();
        if let Some(status) = daemon.child.try_wait().unwrap() {
            panic!("{name} daemon exited before readiness ({status}): {startup}");
        }
        if let Some((peer, http)) = announced_ports(&startup) {
            daemon.peer = peer;
            daemon.http = http;
            let (status, _) = request(http, "GET", "client", None);
            if status == 200 {
                return daemon;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "{name} daemon HTTP listener did not become ready: {}",
        fs::read_to_string(&log).unwrap()
    );
}

fn known_hosts(port: u16, folder_id: &str) -> Vec<(String, u64)> {
    data(
        port,
        "GET",
        &format!("folders/{folder_id}/knownhosts"),
        None,
    )["knownhosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["host"].as_str().unwrap().to_owned(),
                item["port"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn fresh_link(owner: &Daemon, index: usize) -> (String, String) {
    let share = owner.root.join(format!("owner-{index}"));
    fs::create_dir(&share).unwrap();
    let folder = data(
        owner.http,
        "POST",
        "folders",
        Some(json!({
            "path": share,
            "version": 2,
            "force": true,
            "searchlan": false,
            "searchdht": false,
            "usetracker": false,
            "relay": false,
        })),
    );
    let embedded = format!("127.0.0.1:{}", owner.peer);
    let created = data(
        owner.http,
        "POST",
        &format!("folders/{}/link", folder["id"].as_str().unwrap()),
        Some(json!({"hosts": [embedded]})),
    );
    let link = created["link"].as_str().unwrap().to_owned();
    assert!(link.starts_with(&format!("{LINK_URL}#")));
    (link, embedded)
}

#[test]
fn https_folder_link_in_secret_or_link_merges_known_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let owner = start_daemon(&root, "owner");
    let receiver = start_daemon(&root, "receiver");
    let ports = [owner.peer, owner.http, receiver.peer, receiver.http];
    assert_eq!(ports.into_iter().collect::<HashSet<_>>().len(), 4);
    let extra = "127.0.0.1:9";
    let mut index = 0;
    for field in ["link", "secret"] {
        for hosts in [
            None,
            Some(json!([])),
            Some(json!([extra])),
            Some(json!([format!("127.0.0.1:{}", owner.peer)])),
        ] {
            let (link, _) = fresh_link(&owner, index);
            let dest = root.join(format!("join-{index}"));
            fs::create_dir(&dest).unwrap();
            let mut payload = json!({
                "path": dest,
                field: link,
                "force": true,
                "searchlan": false,
                "searchdht": false,
                "usetracker": false,
                "relay": false,
            });
            if let Some(hosts) = hosts.clone() {
                payload["known_hosts"] = hosts;
            }
            let (status, body) = request(receiver.http, "POST", "folders", Some(payload));
            assert_eq!(status, 200, "join with {field} returned HTTP {status}");
            let joined = body.get("data").cloned().unwrap_or(Value::Null);
            assert_eq!(joined["iswritable"], false);
            let mut expected = vec![("127.0.0.1".to_owned(), u64::from(owner.peer))];
            if hosts
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(extra)))
            {
                expected.push(("127.0.0.1".to_owned(), 9));
            }
            assert_eq!(
                known_hosts(receiver.http, joined["id"].as_str().unwrap()),
                expected
            );
            index += 1;
        }
    }
}
