// SPDX-License-Identifier: MPL-2.0

//! Native Rustle Sync daemon for standard shares over direct TCP.

pub mod arguments;
pub mod startup_config;

#[cfg(unix)]
mod advanced;
#[cfg(unix)]
mod bencode;
#[cfg(unix)]
pub mod cli;
#[cfg(unix)]
mod crypto;
#[cfg(unix)]
pub mod daemon;
#[cfg(unix)]
pub mod decrypt;
#[cfg(unix)]
mod dht;
#[cfg(unix)]
mod folder;
#[cfg(unix)]
pub mod hub;
#[cfg(unix)]
mod hub_io;
#[cfg(unix)]
mod lan;
#[cfg(unix)]
mod links;
#[cfg(unix)]
mod management_http;
#[cfg(unix)]
mod peer;
#[cfg(unix)]
#[doc(hidden)]
pub mod protected_credentials;
#[cfg(all(unix, feature = "protected-db"))]
#[doc(hidden)]
pub mod protected_db;
#[cfg(unix)]
#[doc(hidden)]
pub mod protected_object;
#[cfg(all(unix, feature = "protected-db"))]
#[doc(hidden)]
pub mod protected_selection;
#[cfg(unix)]
mod rate;
#[cfg(unix)]
mod relay;
#[cfg(unix)]
mod tracker;
#[cfg(unix)]
mod transfer;
#[cfg(unix)]
mod udp_limits;
#[cfg(unix)]
mod utp;
#[cfg(unix)]
pub mod volume_key;
#[cfg(unix)]
mod wire;

#[cfg(test)]
mod windows_stream_policy;
