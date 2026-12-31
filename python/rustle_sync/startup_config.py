# SPDX-License-Identifier: MPL-2.0

"""Validate startup JSON before opening storage or starting the daemon."""

import ipaddress
import json
import math
import re


CONFIG_COMMENT = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', re.S)


def read_utf8(path, *, kind):
    """Decode the entire file before discarding comments, never echo input bytes."""
    try:
        return path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(f"Invalid UTF-8 {kind} file") from None


def read_config(path):
    content = read_utf8(path, kind="startup configuration")
    try:
        result = json.loads(CONFIG_COMMENT.sub(lambda match: match[1] or " ", content))
        # Python accepts isolated escaped surrogates; Rust and UTF-8 output do not.
        json.dumps(result, ensure_ascii=False).encode("utf-8")
    except ValueError:
        raise ValueError("Invalid startup JSON configuration") from None
    return result


def read_key_file(path):
    # Keys are ASCII tokens inside the UTF-8 file format, not arbitrary
    # Unicode strings. Strip ASCII whitespace, after removing one leading BOM.
    try:
        return read_utf8(path, kind="key").encode("ascii").strip()
    except UnicodeEncodeError:
        raise ValueError("Invalid ASCII key file") from None


SAMPLE_CONFIG = """// Rustle Sync sample configuration (JSON with // and /* */ comments).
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
"""


def _invalid(path, expected):
    raise ValueError(f"Invalid startup configuration field {path}: expected {expected}")


def _typed(value, path, kind):
    if kind == "string":
        valid = isinstance(value, str)
    elif kind == "boolean":
        valid = type(value) is bool
    elif kind == "number":
        try:
            valid = type(value) in (int, float) and math.isfinite(value)
        except OverflowError:
            valid = False
    elif isinstance(kind, int):
        valid = type(value) is int and 0 <= value < 2 ** kind
        if not valid:
            _invalid(path, f"unsigned {kind}-bit integer")
        return
    elif kind in ("IPv4 address", "IPv6 address"):
        try:
            address = ipaddress.ip_address(value) if isinstance(value, str) else None
            valid = address is not None and address.version == int(kind[3]) and "%" not in value
        except ValueError:
            valid = False
    else:
        raise AssertionError(kind)
    if not valid:
        _invalid(path, kind)


def _object(value, path, fields, *, aliases=(), required=()):
    if not isinstance(value, dict):
        _invalid(path, "object")
    for first, second in aliases:
        if first in value and second in value:
            raise ValueError(f"Invalid startup configuration field {path}.{second}: duplicates {first}")
    for name in required:
        if name not in value:
            raise ValueError(f"Invalid startup configuration field {path}.{name}: required")
    for name, item in value.items():
        key = f"{path}.{name}"
        if name not in fields:
            raise ValueError(f"Unknown startup configuration field {key}")
        kind = fields[name]
        if callable(kind):
            kind(item, key)
        else:
            _typed(item, key, kind)


def _fields(**groups):
    return {name: kind for kind, names in groups.items() for name in names.split()}


def _strings(value, path):
    if not isinstance(value, list):
        _invalid(path, "array")
    for i, item in enumerate(value):
        _typed(item, f"{path}[{i}]", "string")


def _strings_or_text(value, path):
    if not isinstance(value, str):
        _strings(value, path)


def _endpoints(value, path):
    if not isinstance(value, list):
        _invalid(path, "array")
    for i, item in enumerate(value):
        if not isinstance(item, str):
            _object(item, f"{path}[{i}]", {"addr": "string", "addr6": "string"})


def _ssdp(value, path):
    if isinstance(value, str):
        return
    if not isinstance(value, list) or len(value) != 2:
        _invalid(path, "string or [IPv4 address, port]")
    _typed(value[0], f"{path}[0]", "IPv4 address")
    _typed(value[1], f"{path}[1]", 16)


def _shares(value, path):
    if not isinstance(value, list):
        _invalid(path, "array")
    fields = {
        **_fields(string="dir secret", boolean="search_lan use_dht search_dht use_tracker "
                  "use_relay_server overwrite_changes use_sync_trash selective_sync enable_placeholders"),
        "known_hosts": _strings_or_text,
    }
    for i, item in enumerate(value):
        _object(item, f"{path}[{i}]", fields, aliases=(("use_dht", "search_dht"),),
                required=("dir", "secret"))


def _web(value, path):
    _object(value, path, _fields(
        string="listen api_key login password password_hash password_hash_unified "
               "password_hash_salt_unified ssl_certificate ssl_private_key context",
        boolean="force_https",
    ), aliases=(("password_hash", "password_hash_unified"),))
    # Both spellings were already accepted by Rust; use one internal name.
    if "password_hash" in value:
        value["password_hash_unified"] = value.pop("password_hash")


def _defaults(value, path):
    _object(value, path, {"lan_discovery_mode": 8,
                          **_fields(boolean="use_tracker use_relay use_dht")})


def _folder_config(value, path):
    _object(value, path, {"trackers": _endpoints, "relays": _endpoints,
                          "dht_nodes": _endpoints, "refresh": 64})


def validate_startup_config(value):
    _object(value, "config", {
        **_fields(
            string="storage_path directory_root listening_address bind_interface master_secret identity "
                   "device_name folders_storage_path files_default_path link_url link_domain "
                   "sync_conf_url config_url tracker_mode",
            boolean="lan_discovery enable_ipv6 sync_extended_attributes ignore_symlinks "
                    "enable_file_system_notifications master_search_lan master_use_dht "
                    "master_use_tracker master_use_relay transfer_job_verify_downloaded_files "
                    "enable_utp use_upnp tunnel_compress_stream enable_dht use_dht",
            number="folder_rescan_interval network_check_interval config_refresh_interval "
                   "tracker_refresh_interval relay_fallback_delay direct_upgrade_interval "
                   "upnp_timeout dht_refresh_interval dht_query_timeout",
        ),
        **dict.fromkeys(("lan_discovery_mode", "posix_fs_acl_mode"), 8),
        **dict.fromkeys(("listening_port", "lan_port", "external_port", "natpmp_port", "dht_port"), 16),
        "upnp_lease_duration": 32,
        **dict.fromkeys(("download_limit", "upload_limit", "share_file_ttl", "sync_trash_ttl",
                          "max_parallel_peers", "sync_max_time_diff", "tunnel_compress_delay_size",
                          "tunnel_compress_delay_time"), 64),
        "lan_group": "IPv4 address", "lan_group6": "IPv6 address", "natpmp_gateway": "IPv4 address",
        "shared_folders": _shares, "webui": _web, "folder_defaults": _defaults,
        "folder_config": _folder_config, "master_hosts": _strings_or_text,
        "trackers": _endpoints, "relays": _endpoints,
        "tunnel_protocols": _strings_or_text, "tracker_protocols": _strings_or_text,
        "upnp_ssdp_address": _ssdp, "dht_bootstrap_nodes": _strings,
    }, aliases=(("link_url", "link_domain"), ("sync_conf_url", "config_url")))
