// SPDX-License-Identifier: MPL-2.0

//! Validate the explicit startup object (not persisted or fetched settings).

use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{fs, path::Path};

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

pub(crate) fn validate(value: &Value) -> Result<()> {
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

pub fn print_config(path: Option<&Path>) -> Result<Value> {
    match path {
        Some(path) => {
            let value = read_config(path)?;
            validate(&value)?;
            Ok(value)
        }
        None => Ok(json!({})),
    }
}

pub const SAMPLE_CONFIG: &str = r#"// Rustle Sync sample configuration (JSON with // and /* */ comments).
// Uncomment and adjust the options you want to override.
// Restart the daemon (or click "Restart Daemon" in the macOS menu bar) after editing.
{
  // "device_name": "My Mac",
  // "listening_address": "0.0.0.0",
  // "listening_port": 36481,
  // "bind_interface": "",
  // "lan_discovery": true,
  // "enable_ipv6": true,
  // "enable_utp": true,
  // "use_upnp": false,

  // Periodic folder rescan interval in seconds (default: 600).
  // "folder_rescan_interval": 600,
  // "enable_file_system_notifications": true,
  // "sync_extended_attributes": false,
  // "ignore_symlinks": false,
  // "download_limit": 0,
  // "upload_limit": 0,
  // "sync_trash_ttl": 30,

  // Remote config URL for Tracker and Relay discovery.
  // "sync_conf_url": "https://hub.example.com/sync.conf",
  // "config_refresh_interval": 3600,
  // "tracker_mode": "ha",

  // Opt-in DHT bootstrap nodes (["public"] or explicit host:port entries).
  // "dht_bootstrap_nodes": ["public"],

  // Defaults for newly created/joined shares that omit explicit preferences.
  // "folder_defaults": {
  //   "use_tracker": false,
  //   "use_relay": false,
  //   "use_dht": false
  // },

  // Local management Web UI (the macOS menu bar launcher requires a loopback address).
  // "webui": {
  //   "listen": "127.0.0.1:8888",
  //   "force_https": false,
  //   "ssl_certificate": "",
  //   "ssl_private_key": "",
  //   "api_key": "",
  //   "login": "",
  //   "password": ""
  // }
}
"#;

pub(crate) fn strip_json_comments(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::with_capacity(data.len());
    let mut position = 0;
    let mut quoted = false;
    while let Some(&byte) = data.get(position) {
        let following = data.get(position + 1).copied();
        match (quoted, byte, following) {
            (true, b'\\', Some(next)) => {
                decoded.extend([byte, next]);
                position += 2;
            }
            (_, b'"', _) => {
                quoted = !quoted;
                decoded.push(byte);
                position += 1;
            }
            (false, b'/', Some(b'/')) => {
                position += data[position..]
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .unwrap_or(data.len() - position);
                decoded.push(b' ');
            }
            (false, b'/', Some(b'*')) => {
                let end = data[position + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .context("unterminated config comment")?;
                position += end + 4;
                decoded.push(b' ');
            }
            _ => {
                decoded.push(byte);
                position += 1;
            }
        }
    }
    Ok(decoded)
}

pub(crate) fn read_config(path: &Path) -> Result<Value> {
    let data = read_utf8(path, "startup configuration")?;
    let decoded = strip_json_comments(data.as_bytes())?;
    serde_json::from_slice(&decoded)
        .map_err(|_| anyhow::anyhow!("Invalid startup JSON configuration"))
}

/// The entire file must be valid UTF-8, including discarded JSONC comments.
/// Accept exactly one UTF-8 BOM at the beginning, but never UTF-16/32.
pub(crate) fn read_utf8(path: &Path, kind: &str) -> Result<String> {
    let data = fs::read(path)?;
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data);
    String::from_utf8(data.to_vec()).map_err(|_| anyhow::anyhow!("Invalid UTF-8 {kind} file"))
}

#[cfg(any(unix, test))]
pub(crate) fn read_key_file(path: &Path) -> Result<String> {
    let text = read_utf8(path, "key")?;
    ensure!(text.is_ascii(), "Invalid ASCII key file");
    Ok(text)
}

#[cfg(test)]
mod text_tests {
    use super::*;

    #[test]
    fn utf8_config_and_key_inputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("配置.jsonc");
        let payload = "// 注释\r\n{\"device_name\":\"设备\"}".as_bytes();
        fs::write(&file, payload)?;
        assert_eq!(read_config(&file)?, json!({"device_name": "设备"}));
        fs::write(&file, [&[0xef, 0xbb, 0xbf], payload].concat())?;
        assert_eq!(read_config(&file)?, json!({"device_name": "设备"}));
        for data in [
            &b"// \xff\n{}"[..],
            &b"\xff"[..],
            &b"\xff\xfe{}"[..],
            &b"{\"device_name\":\"\\ud800\"}"[..],
        ] {
            fs::write(&file, data)?;
            assert!(read_config(&file).is_err());
        }
        {
            fs::write(&file, b"\xef\xbb\xbfExampleToken\r\n")?;
            assert_eq!(read_key_file(&file)?.trim(), "ExampleToken");
            for data in [&b"\xffExampleToken"[..], "设备".as_bytes()] {
                fs::write(&file, data)?;
                assert!(read_key_file(&file).is_err());
            }
        }
        Ok(())
    }
}
