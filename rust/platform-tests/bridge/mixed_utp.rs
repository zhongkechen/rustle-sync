// SPDX-License-Identifier: MPL-2.0

//! Native Rust/Python uTP module interoperability on one dual-stack UDP
//! endpoint per side, each using its real TCP listener port.

use crate::{bridge_stream::BridgeStream, tcp_listener, udp_listener, utp};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(12);
const FAMILY: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];
const SIZE: usize = 128 * 1024 + 17;

fn payload(seed: u8) -> Vec<u8> {
    (0..SIZE)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect()
}

fn bound() -> (TcpListener, Arc<utp::Endpoint>) {
    let tcp = tcp_listener::bind_peer("0.0.0.0:0", true).unwrap();
    let local = tcp.local_addr().unwrap();
    assert!(local.is_ipv6() && local.ip().is_unspecified());
    let endpoint =
        udp_listener::bind_peer_udp(local, |addr| utp::Endpoint::bind_with_policy(addr, true))
            .unwrap();
    assert_eq!(
        endpoint.address().unwrap(),
        local,
        "UDP bind must not fall back"
    );
    assert_eq!(endpoint.socket().unwrap().local_addr().unwrap(), local);
    assert!(udp_listener::dht_uses_peer_socket(
        Some(endpoint.port()),
        Some(local.port())
    ));
    (tcp, endpoint)
}

fn exchange(mut stream: BridgeStream, initiator: bool) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    let send = payload(if initiator { 11 } else { 79 });
    let expected = payload(if initiator { 79 } else { 11 });
    let read = |stream: &mut BridgeStream| {
        let mut bytes = vec![0; SIZE];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(
            stream.read(&mut [0]).unwrap(),
            0,
            "expected peer half-close"
        );
    };
    if initiator {
        stream.write_all(&send).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        read(&mut stream);
    } else {
        read(&mut stream);
        stream.write_all(&send).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
    }
}

struct Python(Child, mpsc::Receiver<String>);
impl Drop for Python {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        let _ = self.0.kill();
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match self.0.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                result => {
                    // Do not block indefinitely (or double-panic during an
                    // assertion failure) waiting for a killed child.
                    eprintln!("Python peer cleanup did not finish: {result:?}");
                    break;
                }
            }
        }
    }
}
impl Python {
    fn start(direction: &str, rust_port: u16) -> (Self, u16) {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../python/tests/native_utp_peer.py");
        let python = std::env::var_os("RUSTLE_TEST_PYTHON").unwrap_or_else(|| {
            if cfg!(windows) {
                "python".into()
            } else {
                "python3".into()
            }
        });
        let (tx, rx) = mpsc::channel();
        let mut child = Self(
            Command::new(python)
                .arg(script)
                .arg(direction)
                .arg(rust_port.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
            rx,
        );
        let stdout = child.0.stdout.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let line = child
            .1
            .recv_timeout(TIMEOUT)
            .expect("Python endpoint did not become ready");
        let port = line.strip_prefix("PORT ").unwrap().trim().parse().unwrap();
        assert_ne!(port, 0);
        (child, port)
    }

    fn wait_drained(&self) {
        let line = self
            .1
            .recv_timeout(TIMEOUT)
            .expect("Python endpoint did not drain its connections");
        assert_eq!(line, "DRAINED");
    }

    fn release_and_wait(mut self) {
        // The Python UDP socket must remain bound until Rust's receive loop
        // exits: closing it while Rust sends final ACK/RESET datagrams can
        // surface an asynchronous ICMP port-unreachable as WSAECONNRESET.
        // Coordinate endpoint teardown rather than accepting a socket error.
        let mut stdin = self.0.stdin.take().unwrap();
        stdin.write_all(b"RELEASE\n").unwrap();
        drop(stdin);
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "Python peer failed: {status}");
                return;
            }
            assert!(
                Instant::now() < deadline,
                "Python peer did not finish cleanup"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn run(
    endpoint: &Arc<utp::Endpoint>,
    incoming: Option<utp::Handler>,
) -> thread::JoinHandle<anyhow::Result<()>> {
    // This harness owns the only receive loop. A bounded idle read timeout
    // stops it without leaving background listener threads behind.
    let endpoint = Arc::clone(endpoint);
    thread::spawn(move || endpoint.run_until_idle(incoming, TIMEOUT))
}

fn finish(endpoint: &Arc<utp::Endpoint>, worker: thread::JoinHandle<anyhow::Result<()>>) {
    let port = endpoint.port();
    // Allow the worker's bounded idle timeout to close naturally; verify
    // shutdown error is the configured bounded timeout, not silent success.
    let deadline = Instant::now() + TIMEOUT + TIMEOUT;
    while !worker.is_finished() {
        assert!(
            Instant::now() < deadline,
            "Rust endpoint did not finish its bounded idle receive"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let error = worker.join().unwrap().unwrap_err();
    assert!(
        error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            )),
        "{error}"
    );
    assert_eq!(port, endpoint.port());
    assert_eq!(endpoint.active_test_links(), 0, "Rust links not closed");
}

#[test]
fn python_to_rust_native_utp_both_families() {
    let (_tcp, endpoint) = bound();
    let (tx, rx) = mpsc::channel();
    let worker = run(
        &endpoint,
        Some(Arc::new(move |stream, addr| {
            tx.send((stream, addr)).unwrap();
        })),
    );
    let (peer, peer_port) = Python::start("connect", endpoint.port());
    eprintln!("Python initiator ready");
    for host in FAMILY {
        eprintln!("Python initiator: receiving {host}");
        let (stream, addr) = rx
            .recv_timeout(TIMEOUT)
            .expect("uTP incoming session missing");
        assert_eq!(addr, SocketAddr::new(host, peer_port));
        exchange(stream, false);
        eprintln!("Python initiator: {host} bidirectional payload and FIN verified");
    }
    peer.wait_drained();
    eprintln!("Python initiator drained; waiting for Rust idle receiver");
    finish(&endpoint, worker);
    peer.release_and_wait();
}

#[test]
fn rust_to_python_native_utp_both_families() {
    let (_tcp, endpoint) = bound();
    let worker = run(&endpoint, None);
    let (peer, peer_port) = Python::start("listen", endpoint.port());
    eprintln!("Python responder ready");
    for host in FAMILY {
        eprintln!("Rust initiator: connecting {host}");
        let stream = endpoint.connect(SocketAddr::new(host, peer_port)).unwrap();
        exchange(stream, true);
        eprintln!("Rust initiator: {host} bidirectional payload and FIN verified");
    }
    peer.wait_drained();
    eprintln!("Python responder drained; waiting for Rust idle receiver");
    finish(&endpoint, worker);
    peer.release_and_wait();
}
