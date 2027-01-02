# Installation and deployment

English | [简体中文](installation.zh-CN.md)

This guide covers all installation channels and how to run and deploy a daemon. For the fastest way to try Rustle Sync (Docker and Homebrew for macOS Apple Silicon), see [Quick Start](../README.md#quick-start). For the startup JSON format, see the [configuration guide](configuration.md).

Choose a published version from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) and use matching release versions across deployment channels. The commands below use `v0.6.1` as an example; replace the version with the published release you choose, and use only assets and packages that are available for that release.

> Stable `v0.6.1` supports Linux (`x86_64` and `aarch64`) and macOS on Apple Silicon (`arm64`). Keep backups before syncing important data and use separate state volumes when testing different implementations. Experimental features and prereleases do not establish stable compatibility guarantees.

## Choose an installation

Choose the same published version of Rustle Sync on each device. The Rust implementation is recommended for production; the Python implementation also provides a daemon, Web UI, Hub and one-shot CLI and is useful for scripting. They share the v1 SQLite baseline, but only switch a stopped node between implementations after [verifying both handoff directions](development.md#verify-local-storage) for the versions deployed. Never run two daemons on the same state volume.

| Where you want to run it | Installation |
| --- | --- |
| Linux AMD64 or ARM64, without development tools | [Standalone Linux binary](#standalone-linux-binary) (recommended) |
| Apple Silicon Mac desktop | [macOS app and bundled CLI](#macos-app-apple-silicon--m-series-only) |
| Linux/macOS, using Python | [Python package (PyPI)](#python-package-pypi) |
| Build your own native executable | [Rust package (crates.io)](#rust-package-cratesio) or [source checkout](development.md#set-up-a-checkout) |
| Linux containers | [Container images](#container-images) and [Docker Compose](#docker-compose) |
| Homebrew | [Homebrew](#homebrew-macos-and-linux): menu bar app cask for Apple Silicon and a standalone Rust CLI formula for macOS and Linux |
| Windows | Native support is still [tracked separately](https://github.com/zhongkechen/rustle-sync/issues/109); not a supported deployment target yet |

Verify downloaded archives against the supplied SHA-256 checksum and run `rustle-sync --version` to confirm your installation. If you installed the macOS app, you can open its Web UI from the menu bar, or invoke its bundled executable by absolute path. Keep prerelease/experimental deployments separate from valuable data until you've verified the workflows you need.

## Installation Channels

### Standalone Linux binary

Download the matching `rustle-sync-<version>-linux-x86_64.tar.gz` or `rustle-sync-<version>-linux-aarch64.tar.gz` and its `.sha256` file from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) into the same directory. No separate Rust, OpenSSL or SQLite installation is required; the Web UI is bundled. Supported baseline: glibc 2.35 and Linux kernel 5.15 or newer (Ubuntu 22.04+, Debian 12+); musl and glibc 2.34 (RHEL/Rocky 9) are not supported by these binaries.

```sh
version=0.6.1
arch=$(uname -m)  # x86_64 or aarch64
archive="rustle-sync-$version-linux-$arch.tar.gz"
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${archive%.tar.gz}/rustle-sync" "$HOME/.local/bin/rustle-sync" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rustle-sync --version
```

Keep `$HOME/.local/bin` in your shell's `PATH`. See [Standalone Linux binary and systemd](#standalone-linux-binary-and-systemd) for the supplied non-root systemd service example.

### macOS app (Apple Silicon / M-series only)

Download `rustle-sync-<version>-macos-arm64.dmg` and its `.sha256` file from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases), when attached to the selected release. In the download directory, verify the checksum before opening the DMG:

```sh
shasum -a 256 -c rustle-sync-0.6.1-macos-arm64.dmg.sha256
```

Drag `Rustle Sync.app` to `Applications` and launch it. The menu bar app keeps management on loopback; the bundled CLI is `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`.

- **Configuration and logs:** State and `config.json` live in `~/Library/Application Support/Rustle Sync` (first launch creates a commented `config.json` template if none exists); logs are written to `~/Library/Logs/Rustle Sync/daemon.log` (automatically rotated at 5 MiB to `daemon.log.1`). Set a custom port or `webui.force_https` (including a local self-signed `ssl_certificate`) in `config.json`, then restart the daemon from the menu.
- **Quick controls:** The menu bar refreshes local status every five seconds, showing pause/error state, recent file-transfer activity (idle does not guarantee every file is synchronized), active shares, and online share-peer counts. Use **Pause Sync** / **Resume Sync**, the **Shares** submenu for opening local folders and rescanning active, unpaused standard shares, or **Status & Diagnostics** for unacknowledged alerts. If management authentication is configured, native controls are disabled and the menu directs you to sign in and manage sync in the Web UI; it never reads or stores credentials.
- **Selective placeholders:** Opening a `.rsls` placeholder file launches or focuses `Rustle Sync.app` and opens the share view in the Web UI so you can request the download (it does not automatically download on open).
- **Startup and recovery:** Use **Launch at Login** in the menu bar to manage a per-user LaunchAgent (`~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist`). Unexpected daemon exits are retried with bounded backoff and checked again after system sleep/wake.
- **macOS permissions:** If macOS blocks access to `Desktop`, `Documents`, `Downloads`, removable volumes, or LAN discovery, enable Rustle Sync under **System Settings → Privacy & Security** (**Files & Folders** / **Full Disk Access** and **Local Network**), then select **Restart Daemon**. Existing files and sync history are preserved while a folder is inaccessible.

### Homebrew (macOS and Linux)

The [project tap](https://github.com/zhongkechen/homebrew-tap) publishes verified stable releases starting with `v0.6.0`. For prereleases, use the direct download/package instructions.

```sh
# Apple Silicon macOS app (optional)
brew install --cask zhongkechen/tap/rustle-sync

# Standalone Rust CLI on Apple Silicon macOS or Linux (optional)
brew install --formula zhongkechen/tap/rustle-sync-cli
rustle-sync --version
rustle-sync cli --help
brew services start zhongkechen/tap/rustle-sync-cli  # only if you want a background peer
brew services list
brew services stop zhongkechen/tap/rustle-sync-cli
```

The project cask can distribute an ad-hoc signed app without Apple notarization. If macOS blocks the first launch, verify the official release source and SHA-256, then use **Open Anyway** in Privacy & Security only if you trust it. Do not disable Gatekeeper globally. See [Apple's guidance](https://support.apple.com/en-us/102445).

The formula installs `rustle-sync`; the app keeps using its own bundled CLI. Run `command -v rustle-sync` or use `$(brew --prefix)/bin/rustle-sync` explicitly if a Python installation also provides it. The service state is `$(brew --prefix)/var/rustle-sync-cli`, configuration is `$(brew --prefix)/etc/rustle-sync-cli/config.json`, and logs are `$(brew --prefix)/var/log/rustle-sync-cli.log`. The default management endpoint is [127.0.0.1:8889](http://127.0.0.1:8889/gui/) and the peer listener is port 36482, separate from the app's default ports 8888/36481. Keep management on loopback; adjust the service config and restart as needed. Use distinct state directories and listener ports if running both daemons. Do not start the same share/volume in two daemons concurrently.

Upgrade with `brew upgrade --cask zhongkechen/tap/rustle-sync` or `brew upgrade --formula zhongkechen/tap/rustle-sync-cli`. Stop the service before its upgrade and start it again only if desired. Quit the app and turn off its Launch at Login setting before permanently uninstalling the cask; use `brew uninstall --cask zhongkechen/tap/rustle-sync`. For the formula, stop its service first, then use `brew uninstall --formula zhongkechen/tap/rustle-sync-cli`. Normal uninstall does not intentionally remove configuration, state or synced files. Back up state before upgrades and do not delete either volume to uninstall the app.

See the [maintainer guide](../packaging/homebrew/README.md) for release gates and remaining acceptance checks.

### Python package (PyPI)

On Linux or macOS with Python 3.13 or newer and a PSK-enabled OpenSSL build, install the published package in a virtual environment:

```sh
python3 -c 'import ssl; assert ssl.HAS_PSK'
python3 -m venv .rustle-venv
. .rustle-venv/bin/activate
python3 -m pip install 'rustle-sync==0.6.1'
rustle-sync --version
```

See the [PyPI project](https://pypi.org/project/rustle-sync/) for available versions (prereleases use PEP 440 version strings such as `0.5.0a2`).

### Rust package (crates.io)

If you prefer to compile the released crate yourself, install it from [crates.io](https://crates.io/crates/rustle-sync) using stable Rust, a C toolchain, pkg-config and OpenSSL development headers/libraries:

```sh
cargo install --locked --version '=0.6.1' rustle-sync
rustle-sync --version
```

To build from a development checkout rather than use a release, see [Development and tests](development.md#set-up-a-checkout).

### Container images

See [Quick Start — Install](../README.md#install) for the ready-to-run `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1` (recommended) and `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` container commands. Those commands use host networking so LAN discovery works, and they pass `--http 127.0.0.1:8888` so the passwordless Web UI stays on the local machine. Host networking is fully supported on Linux only; Docker Desktop on macOS and Windows uses a different network model. The default image command still listens on `0.0.0.0:8888` so Docker can publish the port on a bridge network. For a restartable Compose deployment, see [Docker Compose](#docker-compose).

## Running Modes

### Daemon Mode

Install Rustle Sync on Linux or Apple Silicon macOS using one of the channels above, or build from a checkout (`python3 -m pip install ./python` for Python; see the [Rust daemon guide](../rust/README.md) for a native build). Give each node its own state directory.

Start a persistent sync node, then open the [Web UI](http://127.0.0.1:8888/gui/):

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

A loopback-only first start can use:

```sh
rustle-sync serve --storage "$PWD/.rustle-sync" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

`--listen` sets the address peers use for syncing. The loopback example only accepts local connections; to sync across hosts, bind to an interface you control. `--http` sets the management API and Web UI address, which defaults to `127.0.0.1:8888`. Open `http://127.0.0.1:8888/gui/` to manage shares, view peers, and restore older versions. Keep the management interface on loopback rather than exposing it directly to the internet. Reuse the same `--storage` directory after a restart and restrict read and write access to the service account.

To load a JSON configuration, run `rustle-sync serve --config /path/to/config.json`. See [Startup configuration](#startup-configuration) for validation, management authentication, and the [configuration guide](configuration.md) for the file format.

### Mount-loss safety

For writable shares, the daemon remembers the actual directory behind the configured path. If a drive is unmounted or a different directory appears at the same path, the daemon stops scanning that share instead of propagating deletions. Restore the original mount to resume. If you intentionally moved the data to a new directory or filesystem, verify the files there before disconnecting and reconnecting the share to the new root.

For self-hosted discovery, relay, and share-link landing pages, see the [Hub guide](rustle-sync-hub.md).

### Windows desktop Web UI access foundation (development)

Windows desktop launchers must use a separate per-user directory under the
trusted local profile, not a shared installation directory. The launcher
foundation can generate a 256-bit random API key on first run and store it in
an owner-only, protected Windows ACL configuration file. It does not rewrite
existing files or replace credentials when validation fails. Reopening uses the
same private key; the shared dashboard already accepts an API key in its
authentication modal. A future tray must provide an explicit reveal/copy
control, not put the key into a URL, process argument, browser history, log or
environment variable. The dashboard keeps the entered key in memory rather
than browser storage.

The private launcher mode passes only the configuration filename, binds
management to IPv4 loopback, and will not return the local Web UI URL unless
its own child owns the connected endpoint, rejects anonymous API access and
accepts the configured key. If a port is busy, do not attach to that server:
select another unused port or report the conflict. Explicit configurations with the same canonical API-key-only object may be
supplied without changing their bytes, but this foundation requires the same
private ACL and matching key; general JSONC config import and explicit
TLS/Basic-only tray readiness are future work. Separately configured
CLI instances are unchanged. If the generated file is missing, damaged or
has an unsafe ACL, stop the owned daemon and explicitly recover or reconfigure
the credential; do not overwrite the file with a silent reset. Do not disclose
the key to other accounts, and do not treat loopback alone as an access
boundary on a shared PC.

This is a launcher foundation, not a shipped Windows tray or synchronization
runtime. Actual two-ordinary-account access, fast switching, sign-out, restart
and upgrade tests remain necessary. Windows administrators and processes
running as the same user are not isolated by this design; HTTP loopback
does not defend against privileged traffic interception.

## Standalone Linux binary and systemd

Download the x86_64 or aarch64 `.tar.gz` and matching `.sha256` from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases). In the download directory run `sha256sum -c <archive>.sha256` followed by `tar -xzf <archive>` (substitute the actual filename). The bundled binary targets glibc 2.35+ and Linux 5.15+ (Ubuntu 22.04+, Debian 12+; not musl or glibc 2.34 on RHEL/Rocky 9). OpenSSL, SQLite and management assets are embedded. The [standalone Linux binary](#standalone-linux-binary) section above shows a user-local install of the same archive.

For long-running service deployment, the archive includes a [reference unit](../packaging/linux/rustle-sync.service). Install the verified executable at `/usr/local/bin/rustle-sync`, create the dedicated non-root user/group `rustle-sync`, and create `/etc/rustle-sync/config.json` readable by that account only and administrators (e.g. mode 0640). Use a writable dedicated `directory_root` such as `/srv/rustle-sync` outside home directories and grant only necessary access. The unit uses `StateDirectory=rustle-sync` and loopback management; configure the sync listener for remote peers if needed. Review and install the example at `/etc/systemd/system/rustle-sync.service`, then as administrator run `systemctl daemon-reload` and `systemctl enable --now rustle-sync.service`. Use `journalctl -u rustle-sync.service` for logs. See the [package instructions](../packaging/linux/README.md) for details.

## Docker Compose

Save the following as `compose.yaml` in a dedicated deployment directory. It uses the published Rust `v0.6.1` image. Do not use `v0.6.0`: that tag's Linux `arm64` Rust image was published incorrectly. The image already runs as UID/GID `10001` and stores state in `/data`. The published `v0.6.1` image command starts `serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888`, but that tag does not contain `/config/rustle-sync.json`, so the daemon exits. This example omits `--config`. It uses host networking so LAN discovery works. Host networking ignores Compose port publishing, so the command binds management to `127.0.0.1:8888`. The default Web UI has no password, matching the macOS app. Host networking is fully supported on Linux only; Docker Desktop on macOS and Windows uses a different network model. The image defines no `HEALTHCHECK` and ships no HTTP client such as `curl`.

```yaml
name: rustle-sync

services:
  daemon:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync
    restart: unless-stopped
    user: "10001:10001"
    network_mode: host
    command:
      - serve
      - --storage
      - /data
      - --listen
      - 0.0.0.0:36481
      - --http
      - 127.0.0.1:8888
    volumes:
      - rustle-sync-data:/data
      - ./shares:/shares

volumes:
  rustle-sync-data:
```

Create the share directory before the first start. UID `10001` must be able to write `shares/`. To load a custom startup file, create `rustle-config/rustle-sync.json` first and mount it at `/config/rustle-sync.json`; a missing config path becomes a directory mount and the daemon cannot start.

```sh
install -d shares
sudo chown 10001:10001 shares
docker compose up -d
```

Open <http://127.0.0.1:8888/gui/>. The Web UI has no password by default. Port `8888` is management; port `36481` is peer sync. In the Web UI, add shares with the **container** path, for example `/shares/photos`. To use the Python image, change the image to `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` and keep a separate state volume. For remote management, keep the loopback bind and use `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`. If you expose the Web UI beyond localhost or a trusted network, set a password in the mounted config, for example `"webui":{"login":"admin","password":"replace-with-a-private-password"}`.

A new named volume inherits `/data` ownership from the image. If you bind-mount a host state directory instead, run `sudo chown -R 10001:10001` on that directory. The daemon also binds UDP `3838` for LAN discovery. Host networking lets those LAN packets reach the daemon. If you instead use bridge networking, publish `127.0.0.1:8888:8888` and the peer ports, and keep the default `--http 0.0.0.0:8888` so Docker can forward the management port.

View logs with `docker compose logs -f daemon`. Add `--verbose` to the service command when diagnosing connections. To upgrade, stop the stack, back up the config, state volume and shares, change the image tag, then `docker compose pull` and `docker compose up -d`. Do not assume an in-place downgrade is safe. Stop the daemon before copying `/data`; the default volume name is `rustle-sync_rustle-sync-data`. State copies can contain readable keys; see the [threat model](threat-model.md).

If the UI does not load, confirm the daemon is listening on `127.0.0.1:8888` and that you are not using `8888` as a peer port. If peers stay offline, check TCP/UDP `36481`, known hosts, and NAT. If a share reports a missing mount, restore the original bind mount. Permission errors usually mean a host directory is still owned by your login account. See [create or join a share](rustle-sync-usage.md#create-or-join-a-share).

## Startup configuration

See the [configuration guide](configuration.md) for file locations, JSONC syntax, precedence, secrets, reload behaviour, annotated examples, and all startup fields, types, fresh-state defaults and persisted settings.

Use `rustle-sync serve --config /path/to/config.json` to load a configuration file. Startup configuration files support JSONC comments (`//` and `/* ... */`). To generate a commented template or validate a file and print normalized standard JSON (with comments stripped), run:

```sh
rustle-sync serve --dump-sample-config > config.json
rustle-sync serve --config /path/to/config.json --print-config
```

Replace the placeholder paths with directories you have permission to use:

```json
{
  "storage_path": "/path/to/state/rustle-sync",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "folder_rescan_interval": 600,
  "download_limit": 0,
  "upload_limit": 0,
  "webui": {"listen": "127.0.0.1:8888"}
}
```

Both implementations validate the startup JSON before opening the state directory. Use JSON booleans for flags, JSON integers for ports and counts, and the documented string, object or array types; omit optional fields instead of setting them to `null`. Unknown field names (including nested configuration fields), duplicate alias spellings and invalid field types are rejected with the offending field path. A valid explicit command-line option still takes precedence over its JSON setting. This validation applies to the startup configuration, not the separately stored share state or downloaded Hub configuration.

Pass `--verbose` to `rustle-sync serve` when troubleshooting to emit additional connection, reconcile, and incoming file-offer summaries in daemon logs. Keep real share keys, passwords, and tokens out of shared log excerpts.

Authentication is required to bind the management interface to a non-loopback address, except for the official container images. Configure `webui.login` with a password, or use `webui.api_key` for REST requests. Use TLS or a controlled tunnel for remote management. Never commit real credentials.

Management requests are handled with bounded concurrency: each daemon accepts at most 64 simultaneous management connections, and the Rust daemon processes at most 16 application requests at once. Accepted connections use a 5-second idle read/write timeout, and TLS handshakes use a 5-second deadline on the connection worker rather than the listening socket. A stalled client, incomplete upload, or handshake that never starts therefore cannot freeze the management API or graceful shutdown. Long-poll event requests are recognized after query and form decoding, including percent-encoded `action` values. Use a trusted network or a rate-limited reverse proxy if remote management is required.

### Concurrent outgoing peers per share

By default, the daemon schedules up to **10** outgoing peers concurrently per share. Set `"max_parallel_peers": 4` at the top level of the startup JSON or add `--max-parallel-peers 4` to the serve command. The supported range is **1–16**, the command line takes precedence, and changes take effect on restart. This option does not limit the peer roster or change inbound or daemon-wide connection limits.

## POSIX ownership and permissions

Set `posix_fs_acl_mode` at the top level of the startup JSON. Only the integers below are accepted. Restart to apply the setting to the daemon's user shares. Changing it does not rewrite signed history.

| Mode | Newly signed regular files and subdirectories | Receiving a verified POSIX record |
| --- | --- | --- |
| `0` (default) | Add no owner or group record | Use permission bits only and leave ownership decisions local |
| `1` | Send UID, GID, permissions and account names, leaving unresolved names empty | Use numeric UID and GID directly. IDs must mean the same thing on both hosts |
| `2` | Send the record only when both names are available | Resolve both names locally. Never substitute remote IDs if lookup fails |

**Enable mode 1 or 2 only if you trust every writer.** A writer can designate local accounts, including privileged accounts. Peers of an unencrypted share can see account names and IDs. Encrypted shares keep the record inside encrypted metadata. The process needs permission to assign the requested owner and group and must retain access to the paths it manages. Avoid granting extra privileges to sync untrusted shares.

Without a POSIX record, normal permission handling applies. With mapping enabled, an invalid record, failed name lookup or denied ownership change prevents installation of that version. Regular files receive ownership and permissions before replacement. Rustle uses only the low nine permission bits and keeps owner read access on files and owner read, write and search access on directories. Deletion records retain the previous metadata. Deleting a path never requires an ownership change.

Mapping excludes share roots, symlinks, internal service shares and ciphertext-only replicas. Rustle does not install named-user, named-group or default ACLs.

## Choose how peers connect

- **Same network:** Create a share on one node and join on the other with its key. Leave LAN discovery enabled, or add the reachable IP address and peer port under **Known hosts**. Do not enter the Web UI port as a peer port.
- **Across networks:** If one peer is reachable, add its address directly. Tracker and relay are opt-in; ordinary sync does not require a separate discovery service.
- **Remote management:** Keep the Web UI on loopback. From your workstation, `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com` forwards the remote Web UI to your own `http://127.0.0.1:8888/gui/`.

### Tunnel compression

`tunnel_compress_stream` is a top-level JSON option, disabled by default. It enables sending compressed tunnel frames locally; peers do not negotiate support or automatically fall back to uncompressed frames. Leave it disabled when any peer cannot receive those frames, or when its capability is unknown. A peer without receive support can disconnect as soon as it receives a compressed frame. If that happens, set `"tunnel_compress_stream": false` on the Rustle Sync sender and restart it.

### Load a share at startup

Use the Web UI for interactive setup. For an unattended node, add a `shared_folders` array to the JSON above. This example joins a test share through a known TCP peer; replace the sample address and key. Create the directories first and keep the config file readable only by the service account.

~~~json
{
  "shared_folders": [
    {
      "dir": "/path/to/shares/incoming",
      "secret": "PASTE_THE_READ_ONLY_TEST_KEY_HERE",
      "known_hosts": ["192.0.2.10:36481"],
      "search_lan": false
    }
  ]
}
~~~

This is a JSON fragment to merge into the preceding config. Startup shares can enroll directories that already contain files. Begin with an empty directory, and check the key's permissions before using existing data. A share already saved in the state directory is not recreated on each restart; change existing settings in the Web UI or API instead of treating the JSON array as a live desired-state list.

## Ports, state and data directories

Give each running daemon its own state directory. Never run two daemons on the same state volume, and never start the same share in two daemons at once.

| Deployment | Typical state | Typical configuration |
| --- | --- | --- |
| Interactive `serve` | `--storage` or JSON `storage_path` (default `.rustle-sync` in the working directory) | `--config` path you pass; `serve` does not search a default file |
| systemd unit | `/var/lib/rustle-sync` (`StateDirectory=rustle-sync`) | `/etc/rustle-sync/config.json` |
| Homebrew formula service | `$(brew --prefix)/var/rustle-sync-cli` | `$(brew --prefix)/etc/rustle-sync-cli/config.json` |
| macOS app | `~/Library/Application Support/Rustle Sync` | `config.json` in that directory |
| Official container images | `/data` | `/config/rustle-sync.json` |

Restrict state and configuration to the service account and administrators. Share directories live outside the state volume; set `directory_root` to the folders this service should manage. Keep share-root `.sync` metadata, including `.sync/ID`, with the share.

| Listener | Typical port | Exposure |
| --- | --- | --- |
| Sync | TCP/UDP 36481 | Reachable by intended peers |
| Local discovery | UDP 3838 | Local network only |
| Management | TCP 8888 | Loopback by default; use a trusted tunnel for remote access |

Actual ports depend on your configuration; they are not instructions to open all these ports publicly. The management HTTP port is not a peer port.

## Upgrade and backup

Sync is not a backup: a deletion from an authorized writer can propagate. Keep independent, versioned backups of important files and the complete state volume.

Before an upgrade, stop the daemon cleanly (the systemd service, app or container if used) and make a consistent backup of the configuration, private state directory and all managed files/replica metadata. Protect state copies like credentials. Install the matching version from your chosen channel and verify the executable version. Restart against the original state and mounted paths. Check device identity, share status, connections and file contents before trusting the new version with important data. To roll back, stop the new version and use the matching pre-upgrade backup rather than assuming an in-place downgrade is safe.

Channel-specific upgrade commands are in [Homebrew](#homebrew-macos-and-linux) and [Docker Compose](#docker-compose).

## Troubleshooting

- If the Web UI does not load, confirm the management listener and that you opened `/gui/` on the management port, not the peer port.
- If peers stay offline, check the sync listener, known hosts, LAN discovery, NAT, and whether Tracker/Relay were enabled on the share.
- If a share reports an inaccessible or replaced root, restore the original mount rather than generating a new marker or deleting state. See [Mount-loss safety](#mount-loss-safety).
- Pass `--verbose` when diagnosing connections. Review logs for secrets before sharing excerpts.
- For Compose-specific checks, see [Docker Compose](#docker-compose). For share workflow checks, see [diagnose and report sync issues](rustle-sync-usage.md#diagnose-and-report-sync-issues).

### A peer stays offline or only shows "Discovered"

- **Symptom:** A peer never comes online, or a standard share lists it only as **Discovered** (see [See a share's peers](rustle-sync-usage.md#see-a-shares-peers)).
- **Likely cause:** The nodes can see a LAN, Tracker, or DHT candidate but cannot open a sync session, so discovery alone does not mean the peer is reachable.
- **Fix:** Confirm both daemons are running the same share and neither share is paused. On the same network, keep LAN discovery enabled and allow UDP `3838` locally. Make sure the sync port (TCP/UDP `36481` by default) is reachable by the peer and is not blocked by a firewall or NAT. Under **Known Hosts**, use the peer address with the sync port, for example `192.0.2.10:36481`, never the Web UI port. Across networks, enable Tracker or Relay on the share if no peer is directly reachable. See [Choose how peers connect](#choose-how-peers-connect).

### A Docker volume or share directory is not writable

- **Symptom:** The container exits or logs permission errors when opening its state volume or a share directory.
- **Likely cause:** The image runs as UID/GID `10001`, but a bind-mounted host directory is still owned by your login account.
- **Fix:** Create the directories before the first start and give UID/GID `10001` access, for example `install -d shares` followed by `sudo chown 10001:10001 shares`. For a bind-mounted state directory, use `sudo chown -R 10001:10001` on that directory. Do not make the directory writable by everyone. See [Docker Compose](#docker-compose).

### The Web UI port is confused with the sync port

- **Symptom:** The Web UI does not load, or a peer added by address never connects.
- **Likely cause:** The management port and the sync port were swapped. By default the Web UI is at `http://127.0.0.1:8888/gui/` on management port `8888`, while peers sync over port `36481`.
- **Fix:** Open `/gui/` on the management port in your browser, and use the sync port in **Known Hosts** and firewall rules for peers. Actual ports depend on your configuration. See [Ports, state and data directories](#ports-state-and-data-directories).

## Next steps

Once the node is running, follow the [usage guide](rustle-sync-usage.md) to create a share, join with a key, and verify sync on two nodes. For assets, trust boundaries, and hardening, see the [threat model](threat-model.md).

[Back to the documentation index](../README.md#more-documentation)
