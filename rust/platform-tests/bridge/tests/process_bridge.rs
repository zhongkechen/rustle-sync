// SPDX-License-Identifier: MPL-2.0

// These are the actual modules used by the Rust direct CLI Docker transport,
// tested against a genuine child process on native Windows and Linux.
#[path = "../../../src/bridge_stream.rs"]
mod bridge_stream;
#[path = "../../../src/process_bridge.rs"]
mod process_bridge;

use process_bridge::ProcessBridge;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

fn start(mode: &str) -> io::Result<ProcessBridge> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bridge-pipe-fixture"));
    let bridge = ProcessBridge::spawn(command.arg(mode))?;
    bridge.socket.set_read_timeout(Some(TIMEOUT))?;
    bridge.socket.set_write_timeout(Some(TIMEOUT))?;
    Ok(bridge)
}

#[test]
fn process_bridge_transfers_binary_data_and_half_closes() -> io::Result<()> {
    let mut bridge = start("echo")?;
    let payload: Vec<u8> = (0..1024 * 1024 + 19).map(|i| (i % 251) as u8).collect();
    let copy = payload.clone();
    let mut outgoing = bridge.socket.try_clone()?;
    let writer = thread::spawn(move || -> io::Result<()> {
        outgoing.write_all(&copy)?;
        outgoing.shutdown(Shutdown::Write)
    });
    let mut reply = Vec::new();
    bridge.socket.read_to_end(&mut reply)?;
    writer.join().expect("fixture writer panicked")?;
    assert_eq!(reply.len(), payload.len() + 3);
    assert!(reply.starts_with(&payload));
    assert!(reply.ends_with(b"EOF"));
    let _ = bridge.close()?;
    Ok(())
}

#[test]
fn process_bridge_reports_early_child_exit() -> io::Result<()> {
    let mut bridge = start("exit")?;
    assert_eq!(bridge.socket.read(&mut [0])?, 0);
    assert!(!bridge.close()?.success());
    Ok(())
}

#[test]
fn process_bridge_cancels_when_child_output_is_not_drained() -> io::Result<()> {
    let mut bridge = start("blocked-output")?;
    let mut marker = [0; 5];
    bridge.socket.read_exact(&mut marker)?;
    assert_eq!(&marker, b"ready");
    let mut output = [0; 1];
    bridge.socket.read_exact(&mut output)?;
    assert_eq!(output, [0x5a]);
    let start = Instant::now();
    assert!(!bridge.close()?.success());
    assert!(start.elapsed() < TIMEOUT);
    Ok(())
}

#[test]
fn process_bridge_missing_child_fails_at_spawn() {
    let temporary = std::env::temp_dir().join(format!("rustle-no-child-{}", std::process::id()));
    assert!(ProcessBridge::spawn(&mut Command::new(temporary)).is_err());
}
