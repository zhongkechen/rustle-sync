// SPDX-License-Identifier: MPL-2.0

//! Validate the explicit startup object (not persisted or fetched settings).

use anyhow::{bail, ensure, Result};
use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr};

fn invalid(path: &str, expected: &str) -> anyhow::Error {
    anyhow::anyhow!("Invalid startup configuration field {path}: expected {expected}")
}

fn typed(value: &Value, path: &str, kind: &str) -> Result<()> {
    let valid = match kind {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.as_f64().is_some_and(f64::is_finite),
        "unsigned 8-bit integer" => value.as_u64().is_some_and(|n| n <= u8::MAX.into()),
        "unsigned 16-bit integer" => value.as_u64().is_some_and(|n| n <= u16::MAX.into()),
        "unsigned 32-bit integer" => value.as_u64().is_some_and(|n| n <= u32::MAX.into()),
        "unsigned 64-bit integer" => value.is_u64(),
        "IPv4 address" => value
            .as_str()
            .is_some_and(|s| s.parse::<Ipv4Addr>().is_ok()),
        "IPv6 address" => value
            .as_str()
            .is_some_and(|s| s.parse::<Ipv6Addr>().is_ok()),
        _ => unreachable!(),
    };
    if !valid {
        return Err(invalid(path, kind));
    }
    Ok(())
}

fn object(
    value: &Value,
    path: &str,
    aliases: &[(&str, &str)],
    required: &[&str],
    field: impl Fn(&str, &Value, &str) -> Result<()>,
) -> Result<()> {
    let values = value.as_object().ok_or_else(|| invalid(path, "object"))?;
    for (first, second) in aliases {
        ensure!(
            !values.contains_key(*first) || !values.contains_key(*second),
            "Invalid startup configuration field {path}.{second}: duplicates {first}"
        );
    }
    for name in required {
        ensure!(
            values.contains_key(*name),
            "Invalid startup configuration field {path}.{name}: required"
        );
    }
    for (name, value) in values {
        field(name, value, &format!("{path}.{name}"))?;
    }
    Ok(())
}

fn unknown(path: &str) -> anyhow::Error {
    anyhow::anyhow!("Unknown startup configuration field {path}")
}

fn array(value: &Value, path: &str, item: impl Fn(&Value, &str) -> Result<()>) -> Result<()> {
    let items = value.as_array().ok_or_else(|| invalid(path, "array"))?;
    for (i, value) in items.iter().enumerate() {
        item(value, &format!("{path}[{i}]"))?;
    }
    Ok(())
}

fn strings(value: &Value, path: &str) -> Result<()> {
    array(value, path, |value, path| typed(value, path, "string"))
}

fn strings_or_text(value: &Value, path: &str) -> Result<()> {
    if value.is_string() {
        Ok(())
    } else {
        strings(value, path)
    }
}

fn endpoints(value: &Value, path: &str) -> Result<()> {
    array(value, path, |value, path| {
        if value.is_string() {
            return Ok(());
        }
        object(value, path, &[], &[], |name, value, path| match name {
            "addr" | "addr6" => typed(value, path, "string"),
            _ => Err(unknown(path)),
        })
    })
}

fn ssdp(value: &Value, path: &str) -> Result<()> {
    if value.is_string() {
        return Ok(());
    }
    let values = value
        .as_array()
        .filter(|values| values.len() == 2)
        .ok_or_else(|| invalid(path, "string or [IPv4 address, port]"))?;
    typed(&values[0], &format!("{path}[0]"), "IPv4 address")?;
    typed(&values[1], &format!("{path}[1]"), "unsigned 16-bit integer")
}

fn shares(value: &Value, path: &str) -> Result<()> {
    array(value, path, |value, path| {
        object(
            value,
            path,
            &[("use_dht", "search_dht")],
            &["dir", "secret"],
            |name, value, path| match name {
                "dir" | "secret" => typed(value, path, "string"),
                "search_lan"
                | "use_dht"
                | "search_dht"
                | "use_tracker"
                | "use_relay_server"
                | "overwrite_changes"
                | "use_sync_trash"
                | "selective_sync"
                | "enable_placeholders" => typed(value, path, "boolean"),
                "known_hosts" => strings_or_text(value, path),
                _ => Err(unknown(path)),
            },
        )
    })
}

fn web(value: &Value, path: &str) -> Result<()> {
    object(
        value,
        path,
        &[("password_hash", "password_hash_unified")],
        &[],
        |name, value, path| match name {
            "listen"
            | "context"
            | "api_key"
            | "login"
            | "password"
            | "password_hash"
            | "password_hash_unified"
            | "password_hash_salt_unified"
            | "ssl_certificate"
            | "ssl_private_key" => typed(value, path, "string"),
            "force_https" => typed(value, path, "boolean"),
            _ => Err(unknown(path)),
        },
    )
}

fn defaults(value: &Value, path: &str) -> Result<()> {
    object(value, path, &[], &[], |name, value, path| match name {
        "lan_discovery_mode" => typed(value, path, "unsigned 8-bit integer"),
        "use_tracker" | "use_relay" | "use_dht" => typed(value, path, "boolean"),
        _ => Err(unknown(path)),
    })
}

fn folder_config(value: &Value, path: &str) -> Result<()> {
    object(value, path, &[], &[], |name, value, path| match name {
        "trackers" | "relays" | "dht_nodes" => endpoints(value, path),
        "refresh" => typed(value, path, "unsigned 64-bit integer"),
        _ => Err(unknown(path)),
    })
}

pub(super) fn validate(value: &Value) -> Result<()> {
    object(
        value,
        "config",
        &[("link_url", "link_domain"), ("sync_conf_url", "config_url")],
        &[],
        |name, value, path| match name {
            "storage_path"
            | "directory_root"
            | "listening_address"
            | "bind_interface"
            | "master_secret"
            | "identity"
            | "device_name"
            | "folders_storage_path"
            | "files_default_path"
            | "link_url"
            | "link_domain"
            | "sync_conf_url"
            | "config_url"
            | "tracker_mode" => typed(value, path, "string"),
            "lan_discovery"
            | "enable_ipv6"
            | "sync_extended_attributes"
            | "ignore_symlinks"
            | "enable_file_system_notifications"
            | "master_search_lan"
            | "master_use_dht"
            | "master_use_tracker"
            | "master_use_relay"
            | "transfer_job_verify_downloaded_files"
            | "enable_utp"
            | "use_upnp"
            | "tunnel_compress_stream"
            | "enable_dht"
            | "use_dht" => typed(value, path, "boolean"),
            "folder_rescan_interval"
            | "network_check_interval"
            | "config_refresh_interval"
            | "tracker_refresh_interval"
            | "relay_fallback_delay"
            | "direct_upgrade_interval"
            | "upnp_timeout"
            | "dht_refresh_interval"
            | "dht_query_timeout" => typed(value, path, "number"),
            "lan_discovery_mode" | "posix_fs_acl_mode" => {
                typed(value, path, "unsigned 8-bit integer")
            }
            "listening_port" | "lan_port" | "external_port" | "natpmp_port" | "dht_port" => {
                typed(value, path, "unsigned 16-bit integer")
            }
            "upnp_lease_duration" => typed(value, path, "unsigned 32-bit integer"),
            "download_limit"
            | "upload_limit"
            | "share_file_ttl"
            | "sync_trash_ttl"
            | "max_parallel_peers"
            | "sync_max_time_diff"
            | "tunnel_compress_delay_size"
            | "tunnel_compress_delay_time" => typed(value, path, "unsigned 64-bit integer"),
            "lan_group" | "natpmp_gateway" => typed(value, path, "IPv4 address"),
            "lan_group6" => typed(value, path, "IPv6 address"),
            "shared_folders" => shares(value, path),
            "webui" => web(value, path),
            "folder_defaults" => defaults(value, path),
            "folder_config" => folder_config(value, path),
            "master_hosts" | "tunnel_protocols" | "tracker_protocols" => {
                strings_or_text(value, path)
            }
            "trackers" | "relays" => endpoints(value, path),
            "upnp_ssdp_address" => ssdp(value, path),
            "dht_bootstrap_nodes" => strings(value, path),
            _ => bail!("Unknown startup configuration field {path}"),
        },
    )
}
