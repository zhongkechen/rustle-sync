# Startup configuration reference

English | [简体中文](configuration-reference.zh-CN.md)

Part of the [documentation index](../README.md#more-documentation). This reference describes the
**shared startup JSON** accepted by the Python and Rust daemons in this
repository. For file locations, JSONC syntax, precedence, secrets, validation
and annotated examples, see the [configuration guide](configuration.md).
Defaults are for a fresh state volume with the field omitted;
existing settings may take precedence. Values in `--dump-sample-config`
are suggested overrides, not necessarily defaults. Windows native sync is
not yet a supported deployment target.

## Validate and apply configuration

```sh
rustle-sync serve --dump-sample-config > config.jsonc
rustle-sync serve --config config.jsonc --print-config
```

JSONC accepts line and block comments. Use JSON booleans and numbers (not
quoted substitutes), omit unused optional values rather than using null,
and use only recognized fields. `--print-config` checks the input shape and
prints normalized JSON, **not** effective defaults, a daemon startup test or
a merged view of persisted settings. It can print credentials: use a
disposable config for validation and do not paste the output into bug reports.
Actual startup checks ranges, keys, paths, authentication and network bindings.

Explicit `serve` flags `--storage`, `--listen`, `--http` (also accepts
`--webui.listen`), `--interval`, `--max-parallel-peers` and `--link-url`
(legacy `--link-domain`) override the corresponding startup options.
`--verbose` increases diagnostic output. Inspect live settings via the Web UI or
`GET /api/v2/client/settings`. Saved device name, download/upload rates, archive
retention, share and file default directories, one-time job lifetime and
weekly schedule survive restart after they are persisted. In particular, Rust
initializes and saves startup settings on a fresh volume; Python may continue
to use JSON defaults until a setting is explicitly saved through management.
Use management to update either backend reliably; deleting
the state volume to apply a config is unsafe. Most other startup options
require a clean daemon restart. A remote Hub's sync.conf may refresh while
running; share preferences and pause controls can be changed live.

A small, isolated test config (create the directories first, use separate
state per node, and never expose the management interface directly):

```json
{
  "storage_path": "/path/to/state",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "lan_discovery": false,
  "enable_dht": false,
  "folder_rescan_interval": 30,
  "webui": {"listen": "127.0.0.1:8888"}
}
```

## Field tables

Types: `bool` is a JSON boolean, `u8/u16/u32/u64` an unsigned integer of that
width at schema validation (startup may impose narrower bounds), `number`
a finite JSON number, `string[]` an array of strings, and `endpoint[]` an
array of host:port strings or objects with `addr` and/or `addr6` strings
(e.g. `{"addr": "192.0.2.10:3000", "addr6": "[2001:db8::10]:3000"}`).
Use actual reachable endpoints on your network instead of reserved examples.

### Core, paths and local settings

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `storage_path` | `string` | .rustle-sync | State directory relative to the daemon's working directory unless absolute. Never share it between running processes. Overridden by --storage. |
| `directory_root` | `string` | / | Restricts management path browsing and selection. Choose an existing directory with only the data the daemon may manage. |
| `device_name` | `string` | host-dependent | Initial visible name: Python hostname; Rust HOSTNAME environment variable, otherwise Rustle Sync. Persisted name takes precedence. |
| `folders_storage_path` | `string` | working directory | Initial default location for shares, not the security boundary; existing setting takes precedence. |
| `files_default_path` | `string` | folders_storage_path | Initial receive directory for one-time transfers; existing setting takes precedence. |
| `link_url` | `string` | unset | Public HTTP(S) landing URL for browser share links. --link-url overrides it; a Hub can host the landing page. |
| `link_domain` | `string` | unset | Legacy alias for link_url. A bare hostname uses HTTPS and /link; do not set both spellings. |

### Peer listeners, transport and scanning

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `listening_address` | `string` | 0.0.0.0 | Peer bind address; unspecified IPv4 attempts a dual-stack bind when IPv6 is enabled. --listen overrides address and port. |
| `listening_port` | `u16` | 0 | TCP peer port; 0 requests an automatically selected port. Set a stable port explicitly for unattended peers. uTP may bind a different UDP port. |
| `bind_interface` | `string` | unset | Select a LAN interface by name/address; omit when automatic selection is desired (do not uncomment an empty value). |
| `enable_ipv6` | `bool` | true | Enable dual-stack listening and IPv6 discovery where supported. |
| `enable_utp` | `bool` | true | Allow uTP when selected in tunnel_protocols or tracker_protocols. TCP listener remains separate. |
| `tunnel_protocols` | `string or string[]` | tcp, utp, relay | Allowed tunnel transports; string accepts comma/semicolon separators. Set explicit lists for isolated transport tests. |
| `tracker_protocols` | `string or string[]` | utp, tcp | Allowed Tracker transports; same list syntax as tunnel_protocols. |
| `tunnel_compress_stream` | `bool` | false | Enable outgoing compressed frames only if every receiving peer supports them; no negotiation or automatic uncompressed fallback. |
| `tunnel_compress_delay_size` | `u64` | 102400 | Positive size threshold in bytes for tunnel compression batching. |
| `tunnel_compress_delay_time` | `u64` | 10000 | Compression batching delay in microseconds (10000 = 10 ms). |
| `max_parallel_peers` | `u64` | 10 | 1–16 outgoing peers per share; not a cap on the roster or all inbound sessions. --max-parallel-peers overrides. |
| `sync_max_time_diff` | `u64` | 0 | Maximum tolerated peer clock skew in seconds; 0 disables the check. |
| `folder_rescan_interval` | `number` | 600 | Periodic scan interval in seconds (0.1–86400); --interval overrides. Notifications can trigger earlier scans. |
| `enable_file_system_notifications` | `bool` | true | Use filesystem notifications when available; periodic scans remain the fallback. Windows has a native recursive notification adapter that requests scans only; the Windows daemon is not enabled yet. |
| `ignore_symlinks` | `bool` | false | Ignore symlink entries instead of synchronizing the supported symlink representation. |
| `sync_extended_attributes` | `bool` | true | Opt-in/out of extended attribute processing; names must be eligible under the share's StreamsList. The commented sample false is an override, not the default. |
| `posix_fs_acl_mode` | `u8` | 0 | 0: permissions only; 1: numeric UID/GID; 2: resolve names. See the owner/group security cautions in the daemon guide. |
| `sync_trash_ttl` | `u64` | 30 | Archive retention in days (use 0–2147483647); saved account setting takes precedence. Zero disables age-based expiry; do not use archives as the only backup. |
| `share_file_ttl` | `u64` | 259200 | Default one-time transfer lifetime in seconds, 0–31536000; 0 is no expiration. Saved setting takes precedence. |
| `transfer_job_verify_downloaded_files` | `bool` | true | Verify downloaded one-time transfer files; keep enabled unless you understand the verification tradeoff. |

### LAN, DHT, Tracker, Relay and NAT

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `lan_discovery` | `bool` | true | Global LAN discovery switch; each share also needs search_lan. |
| `lan_discovery_mode` | `u8` | 3 | 0 disabled, 1 multicast, 2 broadcast, 3 both. Takes precedence over folder_defaults.lan_discovery_mode. |
| `lan_port` | `u16` | 3838 | Common LAN discovery UDP port (1–65535); set matching values on LAN peers. |
| `lan_group` | `IPv4` | 239.192.0.0 | IPv4 multicast group; coordinate values across LAN peers. |
| `lan_group6` | `IPv6` | ff08::f:5f:1c:6f | IPv6 multicast group when used; coordinate values across LAN peers. |
| `enable_dht` | `bool` | true | Master DHT engine switch. Does not enable DHT on every share. |
| `use_dht` | `bool` | false | Legacy initial per-share preference; folder_defaults.use_dht takes precedence. |
| `dht_port` | `u16` | unset | Omit to share the uTP UDP socket when active, otherwise auto-bind; 0 explicitly requests an automatic separate port; a specified port can match the actual uTP port. |
| `dht_refresh_interval` | `number` | 180 | DHT refresh seconds (0.1–86400). |
| `dht_query_timeout` | `number` | 2 | Positive DHT query timeout in seconds; Rust bounds it at 86400 (use modest timeouts). |
| `dht_bootstrap_nodes` | `string[]` | [] | Explicit bootstrap host:port entries, or opt in to public nodes using public. See the DHT privacy notes. |
| `sync_conf_url` | `string` | unset | HTTP(S) URL for Hub endpoint configuration; live refresh can update discovered endpoints without restarting. |
| `config_url` | `string` | unset | Legacy alias for sync_conf_url; do not use both. |
| `config_refresh_interval` | `number` | 3600 | Startup fallback Hub configuration refresh in seconds. Server refresh/cache affects effective timing. Zero disables Python fetches, but Rust still fetches with a minimum one-second fallback; omit the URL to disable remote configuration in both. |
| `trackers` | `endpoint[]` | [] | Initial tracker endpoints; top-level value takes precedence over folder_config.trackers. Shares must independently enable Tracker. |
| `relays` | `endpoint[]` | [] | Initial relay endpoints; top-level value takes precedence over folder_config.relays. Shares must independently enable Relay. |
| `tracker_mode` | `string` | ha | ha uses multiple available trackers; lb selects a tracker. Use exactly ha or lb. |
| `tracker_refresh_interval` | `number` | 300 | Tracker registration refresh in seconds; use 0.1–86400 for both implementations. |
| `relay_fallback_delay` | `number` | 5 | Delay before attempting Relay, seconds; use 0–86400 for cross-backend compatibility. |
| `direct_upgrade_interval` | `number` | 10 | Interval for attempts to upgrade a relayed session to direct, seconds; use 0–86400. |
| `network_check_interval` | `number` | 5 | Interface/network-change polling in seconds; 0 disables periodic checks. Use 0–86400. |
| `use_upnp` | `bool` | false | Opt in to automatic router port mapping (UPnP with NAT-PMP fallback). Opens reachability beyond the host; use only on a network you control. |
| `external_port` | `u16` | 0 | Requested external TCP mapping/advertised port; 0 uses the internal peer port. |
| `upnp_lease_duration` | `u32` | 3600 | Positive requested lease duration in seconds. |
| `upnp_timeout` | `number` | 2 | Router request timeout in seconds; use 0.1–60 for both implementations. |
| `upnp_ssdp_address` | `string or pair` | 239.255.255.250:1900 | SSDP IPv4 destination as host:port or [IPv4, port]. Normally leave unchanged. |
| `natpmp_gateway` | `IPv4` | auto | Explicit NAT-PMP gateway, otherwise detect default IPv4 gateway when supported. |
| `natpmp_port` | `u16` | 5351 | NAT-PMP gateway UDP port. |

### Bandwidth and schedules

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `download_limit` | `u64` | 0 | Initial download cap in KiB/s. Use 0–2147483647; startup JSON 0 means unlimited, saved setting takes precedence. |
| `upload_limit` | `u64` | 0 | Initial upload cap in KiB/s; same semantics as download_limit. |

### New-share and static endpoint defaults

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `folder_defaults` | `object` | {} | Defaults for newly created/joined shares; existing settings are persisted separately. |
| `folder_defaults.lan_discovery_mode` | `u8` | 3 | Legacy nested LAN mode fallback; top-level lan_discovery_mode takes precedence. |
| `folder_defaults.use_tracker` | `bool` | false | Enable Tracker by default for new shares if configured. |
| `folder_defaults.use_relay` | `bool` | false | Enable Relay by default for new shares if configured; note different key in shared_folders. |
| `folder_defaults.use_dht` | `bool` | false | Initial preference for new shares; overrides top-level use_dht. |
| `folder_config` | `object` | {} | Legacy static endpoint configuration, not a live desired-state share list. |
| `folder_config.trackers` | `endpoint[]` | [] | Fallback initial Tracker endpoints. |
| `folder_config.relays` | `endpoint[]` | [] | Fallback initial Relay endpoints. |
| `folder_config.dht_nodes` | `endpoint[]` | [] | Additional initial DHT bootstrap endpoints. |
| `folder_config.refresh` | `u64` | unset | Accepted legacy shape. Use config_refresh_interval or a live Hub sync.conf refresh for scheduling; do not rely on this static field to set the live interval. |

### Existing-key share and linked-device bootstrap

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `shared_folders` | `object[]` | [] | Register previously unknown shares once at startup. Omitting an entry later does not remove the registered share. |
| `shared_folders[].dir` | `string` | required | Actual local directory, must respect management confinement; use a disposable empty directory for an initial join. |
| `shared_folders[].secret` | `string` | required | Standard share key, not a public placeholder. Treat as a credential; no real keys in tracked config. |
| `shared_folders[].known_hosts` | `string or string[]` | [] | Initial known peers (host:port, bracket IPv6). |
| `shared_folders[].search_lan` | `bool` | true | Use LAN discovery for this share if globally enabled. |
| `shared_folders[].use_dht` | `bool` | folder default | Per-share DHT preference. |
| `shared_folders[].search_dht` | `bool` | folder default | Alias for use_dht; do not set both. |
| `shared_folders[].use_tracker` | `bool` | folder default | Per-share Tracker preference. |
| `shared_folders[].use_relay_server` | `bool` | folder default | Per-share Relay preference; not use_relay. |
| `shared_folders[].overwrite_changes` | `bool` | false (F: true) | Permit overwrite of local changes; leave disabled for ordinary shares unless you intend read-only replacement. F storage defaults true. |
| `shared_folders[].use_sync_trash` | `bool` | true | Keep replaced/deleted versions in the archive according to retention. |
| `shared_folders[].selective_sync` | `bool` | false | Initial selective sync preference (supported share types only); set explicitly to avoid dependence on saved selection defaults. |
| `shared_folders[].enable_placeholders` | `bool` | false | Enable .rsls placeholders where supported. |
| `master_secret` | `string` | unset | Optional M key for linked-device bootstrap; protect as a credential. Existing registration is not recreated. |
| `identity` | `string` | unset | Linked-device identity name; can initialize a new group when no M key is supplied. |
| `master_hosts` | `string or string[]` | [] | Initial known linked-device peers. |
| `master_search_lan` | `bool` | true | Initial linked-device LAN preference. |
| `master_use_dht` | `bool` | folder default | Initial linked-device DHT preference. |
| `master_use_tracker` | `bool` | folder default | Initial linked-device Tracker preference. |
| `master_use_relay` | `bool` | folder default | Initial linked-device Relay preference. |

### Management web UI and API

| Field | JSON type | Default | Behavior |
| --- | --- | --- | --- |
| `webui` | `object` | {} | Management listener configuration; restart required. |
| `webui.listen` | `string` | 127.0.0.1:8888 | HTTP(S) listen host:port; --http overrides. Keep loopback unless you have explicit authentication/TLS and controlled network exposure. |
| `webui.force_https` | `bool` | false | Enable TLS using the supplied certificate and private key. Does not itself provide authentication. |
| `webui.ssl_certificate` | `string` | unset | Certificate PEM file, required when forcing HTTPS. |
| `webui.ssl_private_key` | `string` | unset | Private key PEM file, required when forcing HTTPS. Restrict permissions. |
| `webui.api_key` | `string` | unset | Nonblank management API key; use a private random value and do not include it in logs or URLs. |
| `webui.login` | `string` | unset | Basic auth username; nonempty and no colon, requires password or a compatible hash. |
| `webui.password` | `string` | unset | Basic auth password; protect configuration and use TLS or a trusted tunnel. |
| `webui.password_hash` | `string` | unset | Legacy compatible 64-hex digest alias for password_hash_unified; do not set both. Not a modern KDF or substitute for TLS. |
| `webui.password_hash_unified` | `string` | unset | Compatible password digest; use with compatible salt when migrating configuration, not for inventing new hashes. |
| `webui.password_hash_salt_unified` | `string` | unset | Compatible password digest salt (empty when omitted). |
| `webui.context` | `string` | {} (text | Opaque compatibility context returned by getwebuicontext; not a URL prefix. |


## Runtime limits and weekly schedule

Startup JSON limits are unsigned and use 0 for unlimited. The persisted
management API instead represents unlimited as -1 and 0 as paused. Weekly
rules are configured in Settings, not as a top-level startup JSON field.
A rule contains day (Monday = 0 through Sunday = 6), start and end hours
(0–24, nonempty half-open interval), down_limit and up_limit in KiB/s.
Rules on the same day cannot overlap; unmatched hours use global limits.
Time follows the daemon host's local clock, not the browser timezone.
A daylight-saving hour that does not occur is skipped; a repeated hour
uses the same rule on both occurrences. If local time cannot be read,
the daemon uses the global limits for that evaluation; manual pause is
unchanged. These clock semantics do not imply native Windows daemon or
transfer support.
See [transfer settings](rustle-sync-usage.md#scanning-bandwidth-limits-and-resuming-from-multiple-sources).

## Per-share files and safety

- `.sync/IgnoreList`: share-local ignore rules; see
  [the ignore guide](rustle-sync-usage.md#scanning-bandwidth-limits-and-resuming-from-multiple-sources).
- `.sync/StreamsList`: eligible extended attribute rules; do not include OS
  security metadata indiscriminately.
- `.sync/Archive`: replaced/deleted versions subject to configured retention.
  Use the archive UI to restore rather than editing service data directly.
- `.sync/ID` is identity evidence, not configuration. Preserve it with its
  original volume; an absent/replaced mount pauses synchronization.

Review the [configuration guide](configuration.md), [installation and deployment guide](installation.md), [Hub guide](rustle-sync-hub.md),
[DHT privacy tradeoffs](adr/0007-dht-peer-discovery.md), [threat model](threat-model.md)
and [documentation index](../README.md#more-documentation) before configuring a service or opening network listeners.
