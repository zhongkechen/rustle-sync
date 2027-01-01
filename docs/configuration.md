# Configuration guide

English | [简体中文](configuration.zh-CN.md)

Part of the [documentation index](../README.md#more-documentation). This guide explains the **startup
configuration file** used by `rustle-sync serve`: where the file lives, how it
is written, how it interacts with command-line flags, and how to apply changes.
Per-key types, fresh-state defaults and allowed values stay in the
[startup configuration reference](configuration-reference.md). The two pages
share one field catalogue so the tables are not copied here.

Rust and Python accept the same startup object. Differences that still exist
are listed under [Implementation notes](#implementation-notes). Windows native
sync is not yet a supported deployment target.

## File locations

`serve` reads a configuration file only when you pass `--config`. It does not
search a default path. Packaged launchers supply that flag for you:

| Deployment | How the file is chosen |
| --- | --- |
| Interactive `serve` | The path given to `--config`. Omit the flag to start from built-in defaults plus any other flags. |
| systemd unit | `/etc/rustle-sync/config.json` ([reference unit](../packaging/linux/rustle-sync.service)) |
| Homebrew formula service | `$(brew --prefix)/etc/rustle-sync-cli/config.json` |
| macOS app | `~/Library/Application Support/Rustle Sync/config.json`. First launch writes a commented template if the file is missing. |
| Official container images | `/config/rustle-sync.json` |

Give each node its own file and state directory. Deployment paths, ports and
permissions are in [Installation and deployment](installation.md#ports-state-and-data-directories).

A Hub is **not** configured with this JSON file. `rustle-sync hub` uses
command-line flags; see the [Hub guide](rustle-sync-hub.md). Daemons point at a
Hub with `sync_conf_url` (or the legacy alias `config_url`).

## Precedence

From highest to lowest:

1. Explicit `serve` flags: `--storage`, `--listen`, `--http` (also
   `--webui.listen`), `--interval`, `--max-parallel-peers`, and `--link-url`
   (legacy `--link-domain`).
2. Fields in the `--config` file.
3. Built-in defaults for a fresh state volume.

There is no environment-variable overlay for these startup fields. Two related
environment values are separate from the file:

- Rust uses `HOSTNAME` as the initial `device_name` when that field is omitted
  and no saved name exists; otherwise it uses `Rustle Sync`. Python uses the
  host name from the operating system.
- Rust treats a set `RUSTLE_SYNC_DEBUG` like `--verbose`. Python increases
  logging only when `--verbose` is passed.

Saved management settings can outrank the JSON after they have been persisted.
See [Reload and restart](#reload-and-restart).

## File syntax

The file is JSON with comments (JSONC):

- Line comments start with `//` and run to the end of the line.
- Block comments use `/* ... */`. Nested block comments are not supported.
- Comment markers inside JSON strings are ordinary characters.
- Trailing commas are rejected.
- The root value must be a JSON object. Arrays, strings and other roots fail
  validation.
- Use JSON booleans (`true` / `false`) and JSON numbers. Quoted substitutes
  such as `"true"` or `"36481"` are rejected.
- Omit unused optional fields. Do not set them to `null`.
- Duplicate object keys are not rejected; the last value is kept. Do not rely
  on that. Setting both spellings of an alias (`link_url` and `link_domain`,
  `sync_conf_url` and `config_url`, `password_hash` and
  `password_hash_unified`, or `use_dht` and `search_dht` on one share) is
  rejected.

Encoding follows the [CLI text rules](cli-reference.md#text-encoding): strict
UTF-8, one optional leading UTF-8 BOM, and LF or CRLF line endings. UTF-16 and
malformed UTF-8 are rejected, including inside comments.

## Top-level structure

The object is a flat set of daemon options plus a few nested objects. Unknown
names, including nested names, are rejected with the field path.

| Section | Role | Field table |
| --- | --- | --- |
| Core paths and names | `storage_path`, `directory_root`, device and default folders, share-link landing URL | [Core, paths and local settings](configuration-reference.md#core-paths-and-local-settings) |
| Listeners, transport, scanning | Peer bind address and port, protocols, scan interval, POSIX mode, archive retention | [Peer listeners, transport and scanning](configuration-reference.md#peer-listeners-transport-and-scanning) |
| Discovery and NAT | LAN, DHT, Tracker, Relay, UPnP | [LAN, DHT, Tracker, Relay and NAT](configuration-reference.md#lan-dht-tracker-relay-and-nat) |
| Bandwidth | Initial `download_limit` and `upload_limit` in KiB/s | [Bandwidth and schedules](configuration-reference.md#bandwidth-and-schedules) |
| New-share defaults | `folder_defaults` and legacy `folder_config` | [New-share and static endpoint defaults](configuration-reference.md#new-share-and-static-endpoint-defaults) |
| Startup shares and linked devices | `shared_folders`, `master_secret`, `identity` and related keys | [Existing-key share and linked-device bootstrap](configuration-reference.md#existing-key-share-and-linked-device-bootstrap) |
| Management | `webui` listener, TLS and credentials | [Management web UI and API](configuration-reference.md#management-web-ui-and-api) |

Weekly bandwidth rules are **not** a startup JSON field. Configure them in
Settings; see [runtime limits and weekly schedule](configuration-reference.md#runtime-limits-and-weekly-schedule).
Share-local files such as `.sync/IgnoreList` are also not part of this file;
see [per-share files and safety](configuration-reference.md#per-share-files-and-safety).

Both implementations accept every key in those tables. Schema validation
checks JSON types and integer widths. Startup then applies narrower ranges
(for example `max_parallel_peers` 1–16 and `posix_fs_acl_mode` 0–2).

## Declaring shares

Interactive nodes usually create or join shares in the Web UI. An unattended
node can list previously unknown shares in `shared_folders`. Each entry needs
`dir` and `secret`. Optional keys include `known_hosts`, `search_lan`,
`use_dht` (alias `search_dht`), `use_tracker`, `use_relay_server` (not
`use_relay`), `overwrite_changes`, `use_sync_trash`, `selective_sync` and
`enable_placeholders`.

`shared_folders` is a one-time bootstrap list, not a live desired-state
document. After a share is stored in the state directory, omitting it from a
later file does not remove it. Change existing shares in the Web UI or
management API.

Linked-device bootstrap uses `master_secret`, `identity`, `master_hosts` and
the `master_*` preference keys. An existing registration is not recreated on
restart.

Create the directories first. Startup can enroll a directory that already
contains files; begin with an empty directory and confirm the key's
permissions before using real data. Paths must stay inside `directory_root`.

## Secrets

Treat the configuration file as a credential store. It can contain:

- share keys in `shared_folders[].secret` and `master_secret`
- `webui.password`, `webui.password_hash`, `webui.password_hash_unified`,
  `webui.password_hash_salt_unified` and `webui.api_key`
- TLS private-key paths in `webui.ssl_private_key`

Keep the file readable only by the service account and administrators. Do not
commit real keys, put them in process arguments, or paste `--print-config`
output into issues. State copies can also contain readable keys; see the
[threat model](threat-model.md). Binding management to a non-loopback address
requires `webui.login` with a password, or `webui.api_key`, except for the
official container images. Use TLS or a controlled tunnel for remote management.

`--dump-sample-config` writes empty credential placeholders in comments. Leave
those fields commented until you insert private values.

## Validation and errors

Both implementations validate the startup JSON **before** opening the state
directory. Failures exit with status 1 and a message on stderr. Typical
messages include:

- `Invalid UTF-8 startup configuration file`
- `Invalid startup JSON configuration` (syntax, trailing commas, unterminated
  comments)
- `Unknown startup configuration field config.…`
- `Invalid startup configuration field config.…: expected …`
- `Invalid startup configuration field config.…: duplicates …` for alias pairs
- `Invalid startup configuration field config.shared_folders[0].dir: required`

`--print-config` checks encoding, JSONC syntax, types, unknown fields, aliases
and required share keys. It does **not** apply every startup range, open
paths, test share keys, or bind listeners. A file can pass `--print-config`
and still fail at daemon start, for example `"posix_fs_acl_mode": 3` or
`"max_parallel_peers": 99`.

Actual startup also checks ranges, paths, authentication, certificates and
network bindings. This validation covers the startup file only, not persisted
share state or a downloaded Hub `sync.conf`.

## Sample and print tooling

```sh
rustle-sync serve --dump-sample-config > config.jsonc
rustle-sync serve --config config.jsonc --print-config
```

`--dump-sample-config` prints a commented template and exits. Most values in
that template are commented suggestions, not necessarily defaults. The
uncommented sample is an empty object `{}`.

`--print-config` strips comments, validates the shape, and prints standard
JSON. Without `--config` it prints `{}`. The output is the file contents after
comment removal, not effective defaults, a merged view of persisted settings,
or a daemon startup test. The output can contain credentials.

See the [CLI command reference](cli-reference.md#continuous-daemon-serve) for
the surrounding `serve` flags.

## Reload and restart

The daemon does not watch the configuration file and does not reload it on
SIGHUP. After editing the file, restart the process (or use **Restart Daemon**
in the macOS menu bar).

Some values are persisted after first use. Saved device name, download/upload
rates, archive retention, share and file default directories, one-time job
lifetime and weekly schedule survive restart. Rust initializes and saves
startup settings on a fresh volume; Python may continue to use JSON defaults
until a setting is saved through management. Use the Web UI or
`GET`/`PATCH /api/v2/client/settings` to change those values on either
backend. Deleting the state volume to apply a config is unsafe.

Share preferences and pause controls can change while the daemon is running.
A remote Hub `sync.conf` can refresh while running; omit `sync_conf_url` to
disable that fetch. Most other startup options, including listeners, `webui`,
`posix_fs_acl_mode` and `max_parallel_peers`, take effect after a clean
restart.

## Annotated examples

Replace placeholder paths, addresses and keys. Create the directories first.
Keep management on loopback unless you have authentication, TLS and a
controlled network.

### Minimal

Enough to pin state, confine management browsing, and keep both listeners on
loopback:

```json
{
  "storage_path": "/path/to/state",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "webui": { "listen": "127.0.0.1:8888" }
}
```

An empty object `{}` is also valid and uses built-in defaults, including peer
listen `0.0.0.0` with an automatically selected port.

### Typical self-hosted node

JSONC comments, a stable peer port, LAN discovery left on, management
credentials because some deployments later publish the UI through a tunnel,
and no Hub:

```jsonc
{
  // Private state and the only trees this daemon may manage.
  "storage_path": "/var/lib/rustle-sync",
  "directory_root": "/srv/rustle-sync",
  "device_name": "office-node",

  "listening_address": "0.0.0.0",
  "listening_port": 36481,
  "lan_discovery": true,
  "enable_dht": false,

  "folder_rescan_interval": 600,
  "download_limit": 0,
  "upload_limit": 0,
  "posix_fs_acl_mode": 0,

  "webui": {
    "listen": "127.0.0.1:8888",
    "login": "admin",
    "password": "replace-with-a-private-password"
  }
}
```

Add shares in the Web UI, or merge a `shared_folders` fragment as shown in
[Load a share at startup](installation.md#load-a-share-at-startup).

### Hub client

Start the Hub as described in the [Hub guide](rustle-sync-hub.md). A daemon
that should fetch Tracker and Relay endpoints from that Hub uses startup JSON
like this. Tracker and Relay stay off on each share until you enable them,
either here as defaults for new shares or later in the Web UI:

```jsonc
{
  "storage_path": "/var/lib/rustle-sync",
  "directory_root": "/srv/rustle-sync",
  "listening_address": "0.0.0.0",
  "listening_port": 36481,

  // HTTPS is preferred when the Hub config listener is published.
  "sync_conf_url": "https://hub.example.com/sync.conf",
  "config_refresh_interval": 3600,
  "link_url": "https://hub.example.com/link",

  "folder_defaults": {
    "use_tracker": true,
    "use_relay": true,
    "use_dht": false
  },

  "webui": { "listen": "127.0.0.1:8888" }
}
```

You can also list Tracker and Relay endpoints directly with top-level
`trackers` and `relays` instead of, or in addition to, `sync_conf_url`. See
the [Hub guide](rustle-sync-hub.md) for advertised addresses and Compose.

## Implementation notes

The startup field set is shared. These remaining differences are already
documented in the reference or the code:

| Topic | Python | Rust |
| --- | --- | --- |
| Initial `device_name` | Operating-system host name | `HOSTNAME` if set, otherwise `Rustle Sync` |
| Fresh-volume settings | JSON defaults may remain in effect until a setting is saved through management | Startup settings are initialized and saved on a fresh volume |
| `config_refresh_interval`: `0` | Disables Hub config fetches | Still fetches, with a minimum one-second fallback; omit `sync_conf_url` to disable remote configuration on both |
| `dht_query_timeout` | Positive timeout in seconds | Same, and bounded at 86400 |
| `--verbose` | Flag only | Flag, or a set `RUSTLE_SYNC_DEBUG` |
| Management request workers | At most 64 simultaneous management connections | Same connection cap, and at most 16 application requests at once |
| Non-finite JSON numbers such as `NaN` | Parsed, then rejected as a non-number field | Rejected as invalid JSON |

Do not depend on the last row. Write only finite JSON numbers.

## Related documents

- [Startup configuration reference](configuration-reference.md)
- [Installation and deployment](installation.md)
- [CLI command reference](cli-reference.md)
- [Hub guide](rustle-sync-hub.md)
- [Threat model](threat-model.md)
- [Documentation index](../README.md#more-documentation)

[Back to the documentation index](../README.md#more-documentation)
