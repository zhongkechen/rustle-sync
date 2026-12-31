// SPDX-License-Identifier: MPL-2.0

//! Native console handler test fixture. This is not a Rustle Sync daemon.

use std::env;
use std::fs;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

#[path = "../../../rust/src/daemon/windows_shutdown.rs"]
mod windows_shutdown;

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

fn main() -> std::io::Result<()> {
    let mut args = env::args_os().skip(1);
    let ready = args.next().expect("ready path");
    let stopped = args.next().expect("stopped path");
    windows_shutdown::install()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    fs::write(ready, listener.local_addr()?.port().to_string())?;
    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(50));
    }
    fs::write(stopped, "flushed")?;
    Ok(())
}
