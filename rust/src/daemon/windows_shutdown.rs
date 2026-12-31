// SPDX-License-Identifier: MPL-2.0

//! A targeted console control event requests the same main-loop shutdown as SIGINT.

use std::io;
use std::sync::atomic::Ordering;

use super::SIGNAL_STOP;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

extern "system" fn stop_handler(event: u32) -> i32 {
    match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            SIGNAL_STOP.store(true, Ordering::Release);
            1
        }
        // Do not claim graceful close, logoff or shutdown on the OS's
        // deadline. The forced-stop recovery contract still applies.
        _ => 0,
    }
}

pub(super) fn install() -> io::Result<()> {
    if unsafe { SetConsoleCtrlHandler(Some(stop_handler), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
