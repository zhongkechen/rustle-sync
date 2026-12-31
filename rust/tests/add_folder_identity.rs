// SPDX-License-Identifier: MPL-2.0

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

struct Daemon {
    child: Child,
    http_port: u16,
    _root: tempfile::TempDir,
    share: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_daemon() -> Daemon {
    let root = tempfile::tempdir().unwrap();
    let share = root.path().join("share");
    fs::create_dir(&share).unwrap();
    let storage = root.path().join("storage");
    fs::create_dir(&storage).unwrap();
    let config = root.path().join("config.json");
    fs::write(
        &config,
        json!({
            "directory_root": root.path(),
            "lan_discovery": false,
            "enable_dht": false,
            "enable_utp": false,
            "use_upnp": false,
        })
        .to_string(),
    )
    .unwrap();
    let http_port = free_port();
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
            &format!("127.0.0.1:{http_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let daemon = Daemon {
        child,
        http_port,
        _root: root,
        share,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((200, _)) = try_request(daemon.http_port, "GET", "/api/v2/client", None) {
            return daemon;
        }
        if Instant::now() >= deadline {
            panic!("daemon HTTP listener did not become ready");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn request(port: u16, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    try_request(port, method, path, body).unwrap()
}

fn try_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> std::io::Result<(u16, Value)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let payload = body.map(Value::to_string).unwrap_or_default();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (header, rest) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("HTTP response"))?;
    let status = header
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("HTTP status"))?
        .parse()
        .map_err(|_| std::io::Error::other("HTTP status"))?;
    let json = if rest.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(rest).map_err(|_| std::io::Error::other("HTTP JSON"))?
    };
    Ok((status, json))
}

fn reject_identity_request(port: u16, payload: Value) {
    let (status, body) = request(port, "POST", "/api/v2/folders", Some(&payload));
    assert_eq!(status, 400, "identity folder request must be rejected");
    assert_eq!(body["status"], 400);
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("master endpoint"),
        "rejection must direct callers to the master endpoint"
    );
}

#[test]
fn post_folders_rejects_master_flag_and_supplied_m_keys() {
    let daemon = start_daemon();
    let path = daemon.share.to_string_lossy().into_owned();
    reject_identity_request(
        daemon.http_port,
        json!({"path": path, "master": true, "force": true, "searchlan": false}),
    );

    let (status, generated) = request(
        daemon.http_port,
        "POST",
        "/api/v2/secret",
        Some(&json!({"master": true})),
    );
    assert_eq!(status, 200);
    let secret = generated["data"]["secret"]
        .as_str()
        .expect("generated identity key")
        .to_owned();
    assert!(secret.starts_with('M'));
    reject_identity_request(
        daemon.http_port,
        json!({"path": path, "secret": secret, "force": true, "searchlan": false}),
    );
    let link = format!("https://links.example.invalid/sharing/open/#r=folder&s={secret}");
    reject_identity_request(
        daemon.http_port,
        json!({"path": path, "link": link, "force": true, "searchlan": false}),
    );
    reject_identity_request(
        daemon.http_port,
        json!({"path": path, "secret": link, "force": true, "searchlan": false}),
    );

    let (status, listing) = request(daemon.http_port, "GET", "/api/v2/folders", None);
    assert_eq!(status, 200);
    assert_eq!(listing["data"]["folders"], json!([]));
    assert_eq!(listing["data"]["disconnectedfolders"], json!([]));
    let (status, master) = request(daemon.http_port, "GET", "/api/v2/master", None);
    assert_eq!(status, 200);
    assert_eq!(master["data"]["active"], false);
}
