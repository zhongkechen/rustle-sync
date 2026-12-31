// SPDX-License-Identifier: MPL-2.0

//! Disposable native fixture: bind the requested endpoint, then use the
//! actual daemon console shutdown handler to observe a launcher stop.
//! The small HTTP handler models the management authorization boundary;
//! it is not the daemon or the shared Web UI acceptance test.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[path = "../../rust/src/daemon/windows_shutdown.rs"]
mod windows_shutdown;

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    assert_eq!(args.next().as_deref(), Some("serve".as_ref()));
    assert_eq!(args.next().as_deref(), Some("--storage".as_ref()));
    let storage = PathBuf::from(args.next().unwrap());
    assert_eq!(args.next().as_deref(), Some("--config".as_ref()));
    let config = std::fs::read_to_string(args.next().unwrap())?;
    let key = config
        .strip_prefix("{\"webui\":{\"api_key\":\"")
        .and_then(|s| s.strip_suffix("\"}}\n"));
    assert_eq!(args.next().as_deref(), Some("--http".as_ref()));
    windows_shutdown::install()?;
    let listener = TcpListener::bind(args.next().unwrap().to_str().unwrap())?;
    assert!(args.next().is_none()); // No credentials in argv.
    listener.set_nonblocking(true)?;
    while !SIGNAL_STOP.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_millis(500)))?;
                stream.set_write_timeout(Some(Duration::from_millis(500)))?;
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() || request.is_empty() {
                    continue;
                }
                let mut supplied = None;
                for _ in 0..16 {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("X-Api-Key: ") {
                        supplied = Some(value.trim_end().to_owned());
                    }
                }
                let status = if !request.starts_with("GET /api/v2/client ") {
                    "404 Not Found"
                } else if key.is_none() || supplied.as_deref() == key {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
    drop(listener);
    std::fs::write(storage.join("flushed"), "normal exit")
}
