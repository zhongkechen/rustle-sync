# Rustle Sync (`rustle-sync`)

[![GitHub Release](https://img.shields.io/github/v/release/zhongkechen/rustle-sync)](https://github.com/zhongkechen/rustle-sync/releases)
[![Crates.io](https://img.shields.io/crates/v/rustle-sync)](https://crates.io/crates/rustle-sync)
[![PyPI](https://img.shields.io/pypi/v/rustle-sync)](https://pypi.org/project/rustle-sync/)
[![License](https://img.shields.io/github/license/zhongkechen/rustle-sync)](LICENSE)
[![Rust CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/rust-ci.yml?branch=master&label=Rust%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/rust-ci.yml)
[![Python CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/python-ci.yml?branch=master&label=Python%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/python-ci.yml)
[![macOS CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/macos-ci.yml?branch=master&label=macOS%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/macos-ci.yml)
[![Packaging CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/packaging-ci.yml?branch=master&label=Packaging%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/packaging-ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/codeql.yml?branch=master&label=CodeQL)](https://github.com/zhongkechen/rustle-sync/actions/workflows/codeql.yml)

English | [简体中文](README.zh-CN.md)

**Key-based P2P file sync without vendor servers or device pairing.** Create a share, paste the key on another device, and sync immediately — open source (MPL-2.0) with optional self-hosted discovery and relay.

![Rustle Sync demo: create an encrypted share, copy the key, paste it on another device, and sync files](docs/assets/demo.gif)

## Project Overview

Rustle Sync is a fully open-source peer-to-peer (P2P) file synchronization tool. It keeps folders in sync across devices without a central server or cloud account, with a built-in web interface in 10 languages for setting up and managing sync.

- **Create or join a share easily.** Choose a folder to create a share key. On another device, simply paste the key and choose a local folder to join, with no separate device pairing. The key grants read-only or read-write access.
- **Send files once.** Create an expiring link without setting up a permanent share.
- **Resume interrupted transfers.** Pick up where you left off, even from another peer that has the same file version.
- **Selective sync.** Sync only the files you need. You can also keep a ciphertext-only replica or restore older versions when archiving is enabled.
- **Connect across networks.** Discover peers on your local network or host your own discovery and relay service when direct connections aren't possible.
- **Interoperate with some Resilio Sync standard shares.** Connect directly to a known peer to pull or publish files.

### Design comparison

Rustle Sync, Resilio Sync, and Syncthing all sync files between peers without requiring central cloud storage. They differ in how peers are admitted, how they connect, and what they keep locally.

| Design area | Rustle Sync | Resilio Sync | Syncthing |
| --- | --- | --- | --- |
| Open source and implementation | Yes, [MPL-2.0](LICENSE). Python for feature validation and [Rust](rust/README.md) for production. | No, [proprietary license](https://help.resilio.com/hc/en-us/articles/31116248751123-Licensing-in-Resilio-Sync-3-0). Implementation language not publicly confirmed. | Yes, [MPL-2.0](https://github.com/syncthing/syncthing/blob/main/LICENSE). Core written in [Go](https://github.com/syncthing/syncthing/blob/main/go.mod). |
| Maintenance status (2026-12) | **Actively developing** new features and the Rust implementation. | **Infrequent maintenance releases (Personal desktop).** The [official changelog](https://help.resilio.com/hc/en-us/articles/31386579044755-Resilio-Sync-3-0-change-log) lists over a year between 3.1.2 and 3.1.3, with the latter focused on compatibility and fixes. | **Actively maintained.** [v2.2.0](https://github.com/syncthing/syncthing/releases/tag/v2.2.0) shipped on 2026-12-08 with a security fix. |
| Joining and permissions | **Standard shares:** join with a key granting read-only or read-write access, without device pairing. **[Advanced shares](docs/rustle-sync-usage.md#advanced-sharing):** individual member approval, roles, and revocation. | **Standard shares:** join with a key granting read-only or read-write access, without device pairing. **[Advanced shares](https://help.resilio.com/hc/en-us/articles/204754679-What-s-the-difference-between-Standard-and-Advanced-folders):** individual member approval, roles, and revocation. | Add peers by [Device ID](https://docs.syncthing.net/intro/getting-started.html) and select which folders they can sync. [Send Only and Receive Only modes](https://docs.syncthing.net/users/foldertypes.html) control local behavior, not remote member roles. |
| Discovery and relay | **No vendor servers required.** LAN or known addresses; optional tracker and relay via a [self-hosted Hub](docs/rustle-sync-hub.md) (off by default). Per-folder opt-in [BEP 5 DHT](docs/adr/0007-dht-peer-discovery.md), with self-hosted bootstrap and no default public seeds. | Direct connections via LAN or known addresses; vendor [tracker](https://help.resilio.com/hc/en-us/articles/204754759-What-ports-and-protocols-are-used-by-Sync) and [relay](https://help.resilio.com/hc/en-us/articles/204754779-What-is-a-Relay-Server) are enabled by default. Disabling both removes automatic internet discovery and relay fallback; new cross-network peers require a manually configured reachable address. [DHT](https://help.resilio.com/hc/en-us/articles/206216855-Resilio-Sync-change-log) was supported in older versions but is no longer officially supported. Custom tracker or relay servers are not officially supported. | **No vendor servers required.** Public [HTTPS discovery](https://docs.syncthing.net/specs/globaldisco-v3.html) and relay are on by default; use LAN, static addresses, or self-host [discovery](https://docs.syncthing.net/users/stdiscosrv.html) and [relay](https://docs.syncthing.net/users/strelaysrv.html). |
| Direct transports | TCP and [uTP v1 (BEP 29)](https://www.bittorrent.org/beps/bep_0029.html); no uTP2 or uTP3. QUIC planned ([ADR 0008](docs/adr/0008-quic-direct-transport.md)). | TCP, [uTP and uTP2](https://help.resilio.com/hc/en-us/articles/360001331930-Performance-overview), [uTP3 (ZGT)](https://docs.resilio.com/content/jobs/agent_connectivity_map_in_a_job/). | [TCP and QUIC](https://docs.syncthing.net/users/firewall.html), not uTP. |
| Selective downloads and ignore rules | Supports ignore rules and selective downloads in the Web UI. Optional `.rsls` placeholders on Linux and macOS show undownloaded files. | Supports [ignore rules](https://help.resilio.com/hc/en-us/articles/205458165-Ignoring-files-in-Sync-Ignore-List) and [Selective Sync](https://help.resilio.com/hc/en-us/articles/205458095-Selective-Sync) with placeholders or on-demand downloads on supported desktop and mobile clients. | Supports [ignore rules](https://docs.syncthing.net/users/ignoring.html), but not placeholder-based on-demand downloads. |
| Encrypted replicas | An F key lets a peer store and forward ciphertext without decrypting it. | An [F key](https://help.resilio.com/hc/en-us/articles/207370466-Encrypted-folders) lets a peer store and forward ciphertext without decrypting it. | [Receive Encrypted](https://docs.syncthing.net/users/untrusted.html) keeps ciphertext on an untrusted device, with a per-folder password configured on the trusted side. |
| One-time transfers | Send files once using an expiring link, without creating a persistent share. | [Send files once](https://help.resilio.com/hc/en-us/articles/115000401010-Sharing-single-file) using an expiring link, without creating a persistent share. | Not supported. |
| Full post-quantum protection | **Planned.** [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.md) hybrid post-quantum key exchange; [ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.md) new encrypted share format with hybrid signatures. | Not supported. Standard shares use [Ed25519 signatures](https://help.resilio.com/hc/en-us/articles/206767810-Key-structure-and-flow) and classical [SRP/DHE-PSK key exchange](https://help.resilio.com/hc/en-us/articles/207371636-Power-user-preferences). | Not supported in full. [Go TLS](https://go.dev/doc/go1.26#crypto/tls) supports hybrid post-quantum key exchange, but [device authentication](https://docs.syncthing.net/dev/device-ids.html) still uses Ed25519. |

> **Disclaimer**
>
> **Rustle Sync** is an independent project and is not affiliated with or endorsed by Resilio Sync’s publisher. The product name is used only to identify the product for comparison and to describe interoperability. This repository does not distribute proprietary source code, binaries, or license material from that product.

## Quick Start

### Fastest way to try

Pick the quickest path for your platform (replace `v0.6.0` with the latest release on [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases)):

- **Docker (Linux `amd64` / `arm64`, single command block):**

  ```sh
  install -d -m 700 rustle-config &&
    printf '{"webui":{"login":"admin","password":"%s"}}\n' "$(openssl rand -hex 24)" > rustle-config/rustle-sync.json &&
    chmod 0644 rustle-config/rustle-sync.json &&
    docker run -d --name rustle-sync \
      -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
      -v rustle-sync-data:/data \
      --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
      ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0
  ```

  Open <http://127.0.0.1:8888/gui/> and sign in with username `admin` and the generated password in `rustle-config/rustle-sync.json`. See [Container images](#container-images) for mounting folders to sync and UID 10001 permissions.

- **macOS (Apple Silicon / M-series `.dmg`):** Download `rustle-sync-0.6.0-macos-arm64.dmg` and its `.sha256` from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases), verify the checksum, drag `Rustle Sync.app` to `Applications`, and launch it. See [macOS app details](#macos-app-apple-silicon--m-series-only) below (or install via [Homebrew](#homebrew-macos-and-linux)).

![Rustle Sync Web UI showing an active encrypted share with one peer online](docs/assets/webui-screenshot-en.png)

### Installation

Choose a published version from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) and choose one installation method below. Use matching release versions across deployment channels. The commands below use `v0.6.0` as an example; replace the version with the published release you choose, and use only assets and packages that are available for that release.

> Stable `v0.6.0` supports Linux (`x86_64` and `aarch64`) and macOS on Apple Silicon (`arm64`). Keep backups before syncing important data and use separate state volumes when testing different implementations. Experimental features and prereleases do not establish stable compatibility guarantees.

#### Standalone Linux binary (recommended)

Download the matching `rustle-sync-<version>-linux-x86_64.tar.gz` or `rustle-sync-<version>-linux-aarch64.tar.gz` and its `.sha256` file from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) into the same directory. No separate Rust, OpenSSL or SQLite installation is required; the Web UI is bundled. Supported baseline: glibc 2.35 and Linux kernel 5.15 or newer (Ubuntu 22.04+, Debian 12+); musl and glibc 2.34 (RHEL/Rocky 9) are not supported by these binaries.

```sh
version=0.6.0
arch=$(uname -m)  # x86_64 or aarch64
archive="rustle-sync-$version-linux-$arch.tar.gz"
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${archive%.tar.gz}/rustle-sync" "$HOME/.local/bin/rustle-sync" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rustle-sync --version
```

Keep `$HOME/.local/bin` in your shell's `PATH`. See [daemon deployment](docs/rustle-sync-daemon.md#standalone-linux-binary-and-systemd) for the supplied non-root systemd service example.

#### macOS app (Apple Silicon / M-series only)

Download `rustle-sync-<version>-macos-arm64.dmg` and its `.sha256` file from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases), when attached to the selected release. In the download directory, verify the checksum before opening the DMG:

```sh
shasum -a 256 -c rustle-sync-0.6.0-macos-arm64.dmg.sha256
```

Drag `Rustle Sync.app` to `Applications` and launch it. The menu bar app keeps management on loopback; the bundled CLI is `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`.

- **Configuration and logs:** State and `config.json` live in `~/Library/Application Support/Rustle Sync` (first launch creates a commented `config.json` template if none exists); logs are written to `~/Library/Logs/Rustle Sync/daemon.log` (automatically rotated at 5 MiB to `daemon.log.1`). Set a custom port or `webui.force_https` (including a local self-signed `ssl_certificate`) in `config.json`, then restart the daemon from the menu.
- **Quick controls:** The menu bar refreshes local status every five seconds, showing pause/error state, recent file-transfer activity (idle does not guarantee every file is synchronized), active shares, and online share-peer counts. Use **Pause Sync** / **Resume Sync**, the **Shares** submenu for opening local folders and rescanning active, unpaused standard shares, or **Status & Diagnostics** for unacknowledged alerts. If management authentication is configured, native controls are disabled and the menu directs you to sign in and manage sync in the Web UI; it never reads or stores credentials.
- **Selective placeholders:** Opening a `.rsls` placeholder file launches or focuses `Rustle Sync.app` and opens the share view in the Web UI so you can request the download (it does not automatically download on open).
- **Startup and recovery:** Use **Launch at Login** in the menu bar to manage a per-user LaunchAgent (`~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist`). Unexpected daemon exits are retried with bounded backoff and checked again after system sleep/wake.
- **macOS permissions:** If macOS blocks access to `Desktop`, `Documents`, `Downloads`, removable volumes, or LAN discovery, enable Rustle Sync under **System Settings → Privacy & Security** (**Files & Folders** / **Full Disk Access** and **Local Network**), then select **Restart Daemon**. Existing files and sync history are preserved while a folder is inaccessible.

#### Homebrew (macOS and Linux)

The [project tap](https://github.com/zhongkechen/homebrew-tap) publishes verified
stable releases starting with `v0.6.0`. For prereleases, use the direct
download/package instructions above and below.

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

The project cask can distribute an ad-hoc signed app without Apple
notarization. If macOS blocks the first launch, verify the official release
source and SHA-256, then use **Open Anyway** in Privacy & Security only if
you trust it. Do not disable Gatekeeper globally. See
[Apple's guidance](https://support.apple.com/en-us/102445).

The formula installs `rustle-sync`; the app keeps using its own bundled CLI.
Run `command -v rustle-sync` or use `$(brew --prefix)/bin/rustle-sync` explicitly if a
Python installation also provides it. The service state is
`$(brew --prefix)/var/rustle-sync-cli`, configuration is
`$(brew --prefix)/etc/rustle-sync-cli/config.json`, and logs are
`$(brew --prefix)/var/log/rustle-sync-cli.log`. The default management
endpoint is [127.0.0.1:8889](http://127.0.0.1:8889/gui/) and the peer listener
is port 36482, separate from the app's default ports 8888/36481. Keep
management on loopback; adjust the service config and restart as needed.
Use distinct state directories and listener ports if running both daemons.
Do not start the same share/volume in two daemons concurrently.

Upgrade with `brew upgrade --cask zhongkechen/tap/rustle-sync` or
`brew upgrade --formula zhongkechen/tap/rustle-sync-cli`. Stop the service
before its upgrade and start it again only if desired. Quit the app and turn
off its Launch at Login setting before permanently uninstalling the cask;
use `brew uninstall --cask zhongkechen/tap/rustle-sync`. For the formula,
stop its service first, then use
`brew uninstall --formula zhongkechen/tap/rustle-sync-cli`. Normal uninstall
does not intentionally remove configuration, state or synced files. Back up
state before upgrades and do not delete either volume to uninstall the app.

See the [maintainer guide](packaging/homebrew/README.md) for release gates and
remaining acceptance checks.

#### Python package (PyPI)

On Linux or macOS with Python 3.13 or newer and a PSK-enabled OpenSSL build, install the published package in a virtual environment:

```sh
python3 -c 'import ssl; assert ssl.HAS_PSK'
python3 -m venv .rustle-venv
. .rustle-venv/bin/activate
python3 -m pip install 'rustle-sync==0.6.0'
rustle-sync --version
```

See the [PyPI project](https://pypi.org/project/rustle-sync/) for available versions (prereleases use PEP 440 version strings such as `0.5.0a2`).

#### Rust package (crates.io)

If you prefer to compile the released crate yourself, install it from [crates.io](https://crates.io/crates/rustle-sync) using stable Rust, a C toolchain, pkg-config and OpenSSL development headers/libraries:

```sh
cargo install --locked --version '=0.6.0' rustle-sync
rustle-sync --version
```

For container deployments, see [Container images](#container-images) below. To build from a development checkout rather than use a release, see [Development and tests](docs/development.md#set-up-a-checkout).

### Daemon Mode

Start a persistent sync node, then open the [Web UI](http://127.0.0.1:8888/gui/):

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

To load a JSON configuration, run `rustle-sync serve --config /path/to/config.json`.

### Hub Mode

For self-hosted discovery and relay, start a separate hub with Tracker, Relay, `/sync.conf`, and optional DHT bootstrap:

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

### Container Images

Use the published, version-tagged Linux AMD64/ARM64 images from GitHub Container Registry:
`ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0` (recommended) or
`ghcr.io/zhongkechen/rustle-sync-python:v0.6.0`. Replace the example tag
with the selected [GitHub Release](https://github.com/zhongkechen/rustle-sync/releases).
Docker selects the architecture automatically. Sign in to GHCR first if the packages are private.

Create the management login first. The file must be readable by the container's
UID 10001; keep its host directory private. The command below generates a random
password. Read it from the config file and use it with the username `admin` when opening the Web UI.

```sh
install -d -m 700 rustle-config
password=$(openssl rand -hex 24)
printf '{"webui":{"login":"admin","password":"%s"}}\n' "$password" > rustle-config/rustle-sync.json
chmod 0644 rustle-config/rustle-sync.json
```

```sh
docker run -d --name rustle-sync \
  -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
  -v rustle-sync-data:/data \
  --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
  ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0
```

Open <http://127.0.0.1:8888/gui/>. Keep the management port bound to host loopback.
Use separate volumes until you [verify both handoff directions](docs/development.md#verify-local-storage)
for the builds you deploy. Only one daemon may own a volume at a time.
Mount directories to sync at additional paths writable by UID 10001.
Either image also accepts `hub`, `cli`, or other Rustle Sync subcommands.

### More Documentation

- [Command-line usage](python/docs/cli.md): shared Rust/Python `cli`, `decrypt`, and `migrate` commands (list, pull, resume, publish, delete, offline F-replica recovery, and state migration).
- [Python API](python/docs/python-api.md): use Rustle Sync from Python.
- [Deploy the daemon](docs/rustle-sync-daemon.md): configure a sync node, listeners, state, and management authentication.
- [Use a running node](docs/rustle-sync-usage.md): create and join shares, download selectively, restore files, and verify sync with two local nodes.
- [Advanced sharing](docs/rustle-sync-usage.md#advanced-sharing) covers invitations, approvals, and per-member permissions.
- [Hub guide](docs/rustle-sync-hub.md): self-host Tracker, Relay, DHT bootstrap, and the share-link landing page.
- [Development and tests](docs/development.md) covers local setup, end-to-end tests and storage checks.
- [ADR 0001](docs/adr/0001-local-storage-format.md) describes the shared v1 storage draft. Local encryption and key protection are planned. Current volumes and backups may contain readable keys.
- [ADR 0004](docs/adr/0004-snapshot-replay-and-rollback-protection.md) proposes signed parent references and durable checkpoints to prevent replay of old snapshots and deletions.
- [ADR 0005](docs/adr/0005-post-quantum-advanced-sharing.md) proposes post-quantum advanced sharing with per-device signatures, revocable grants and explicit migration from existing advanced shares.
- [ADR 0006](docs/adr/0006-web-ui-form-login.md) proposes a default Web UI login form, an optional HTTP Basic Auth prompt and continued support for existing management API clients.
- [ADR 0007](docs/adr/0007-dht-peer-discovery.md) explains how to enable DHT discovery, what it reveals and how to verify it without fallback.
- [ADR 0008](docs/adr/0008-quic-direct-transport.md) proposes optional QUIC direct peer transport.
- [Contributing](CONTRIBUTING.md) covers Rust and Python parity, data safety and verification.

## License

The current source is licensed under the [Mozilla Public License 2.0](LICENSE). 
