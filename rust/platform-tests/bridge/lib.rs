// SPDX-License-Identifier: MPL-2.0

// These are the actual production modules, not a duplicate test implementation.
#[cfg(test)]
#[path = "../../src/bridge_stream.rs"]
mod bridge_stream;
#[cfg(test)]
#[path = "../../src/udp_listener.rs"]
mod udp_listener;

#[cfg(test)]
#[path = "../../src/tcp_listener.rs"]
mod tcp_listener;

#[cfg(test)]
mod mixed_utp;
#[cfg(test)]
#[path = "../../src/os_random.rs"]
mod os_random;
#[cfg(test)]
#[path = "../../src/socket_wait.rs"]
mod socket_wait;
#[cfg(test)]
#[path = "../../src/utp.rs"]
mod utp;
#[cfg(test)]
#[path = "../../src/windows_adapters.rs"]
mod windows_adapters;
