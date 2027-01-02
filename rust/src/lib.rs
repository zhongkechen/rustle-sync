// SPDX-License-Identifier: MPL-2.0

//! Native Rustle Sync daemon for standard shares over direct TCP.

pub mod arguments;
pub mod startup_config;

#[cfg(unix)]
mod advanced;
#[cfg_attr(windows, allow(dead_code))] // Shared wire codec; Windows runtime remains gated.
mod bencode;
mod bridge_stream;
#[cfg(unix)]
pub mod cli;
#[cfg_attr(windows, allow(dead_code))] // Standard keys and manifests, not the daemon.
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
#[cfg(any(unix, all(windows, test)))]
mod local_clock;
#[cfg(unix)]
mod management_http;
mod os_random;
#[cfg(unix)]
mod peer;
mod process_bridge;
#[cfg_attr(windows, allow(dead_code))] // Windows daemon integration remains gated.
mod process_metrics;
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
#[cfg(any(unix, all(windows, test)))]
mod rate;
#[cfg(unix)]
mod relay;
#[cfg(any(unix, all(windows, test)))]
mod schedule;
mod socket_wait;
mod storage_lock;
mod tcp_listener;
#[cfg(unix)]
mod tracker;
#[cfg(unix)]
mod transfer;
#[cfg_attr(windows, allow(dead_code))]
mod udp_limits;
mod udp_listener;
#[cfg_attr(windows, allow(dead_code))] // Transport foundation; daemon remains gated.
mod utp;
#[cfg(unix)]
pub mod volume_key;
#[cfg(windows)]
mod windows_adapters;
#[cfg(windows)]
#[allow(dead_code)]
mod windows_browse;
#[cfg(windows)]
#[allow(dead_code)] // Foundation; integrate when the Windows filesystem port is ready.
mod windows_file_io;
#[cfg(windows)]
#[allow(dead_code)]
mod windows_identity;
#[cfg(windows)]
#[allow(dead_code)] // Foundation; no native daemon installation yet.
mod windows_install;
mod windows_names;
#[cfg(windows)]
#[allow(dead_code)]
#[path = "folder/windows_paths.rs"]
mod windows_paths;
#[cfg(unix)]
mod wire;

#[cfg(windows)]
#[allow(dead_code)] // Read-only name observation foundation.
mod windows_name_observation;

#[cfg(any(windows, test))]
#[allow(dead_code)] // Foundation; not enabled by the daemon.
mod windows_stream_policy;
