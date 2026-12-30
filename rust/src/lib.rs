// SPDX-License-Identifier: MPL-2.0

//! Native Rustle Sync daemon for standard shares over direct TCP.

mod advanced;
mod bencode;
pub mod cli;
mod crypto;
pub mod daemon;
pub mod decrypt;
mod dht;
mod folder;
pub mod hub;
mod hub_io;
mod lan;
mod links;
mod management_http;
mod peer;
mod rate;
mod relay;
mod storage_lock;
mod tracker;
mod transfer;
mod udp_limits;
mod utp;
#[cfg(windows)]
#[allow(dead_code)] // Foundation; integrate when the Windows filesystem port is ready.
mod windows_file_io;
#[cfg(windows)]
#[allow(dead_code)]
mod windows_identity;
mod wire;
