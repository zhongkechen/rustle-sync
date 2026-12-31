// SPDX-License-Identifier: MPL-2.0

//! Disposable native fixture: bind the requested endpoint, then use the
//! actual daemon console shutdown handler to observe a launcher stop.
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
    let _config = args.next().unwrap();
    assert_eq!(args.next().as_deref(), Some("--http".as_ref()));
    windows_shutdown::install()?;
    let listener = TcpListener::bind(args.next().unwrap().to_str().unwrap())?;
    while !SIGNAL_STOP.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(listener);
    std::fs::write(storage.join("flushed"), "normal exit")
}
