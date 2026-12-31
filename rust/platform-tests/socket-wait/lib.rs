// SPDX-License-Identifier: MPL-2.0
//! Native checks of the same production modules, before the full daemon port.
#![allow(dead_code)]
#[path = "../../src/bridge_stream.rs"]
mod bridge_stream;
#[path = "../../src/socket_wait.rs"]
mod socket_wait;
