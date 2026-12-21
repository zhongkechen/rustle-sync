# Rustle Sync (`rustle-sync`)

English | [简体中文](README.zh-CN.md)

## Project Overview

Rustle Sync is an open-source, peer-to-peer (P2P) file synchronization tool. It keeps folders in sync across devices without a central server or cloud account, with a built-in web interface for setting up and managing sync.

- **Join with a single share key.** Paste the key and choose a local folder. The key grants read-only or read-write access; there's no separate device-pairing step.
- **Send files once.** Create an expiring link without setting up a permanent share.
- **Resume interrupted transfers.** Pick up where you left off, even from another peer that has the same file version.
- **Choose what each device keeps.** Sync only the files you need, keep a ciphertext-only replica, or restore older versions when archiving is enabled.
- **Connect across networks.** Discover peers on your local network or host your own discovery and relay service when direct connections aren't possible.
- **Interoperate with some Resilio Sync standard shares.** Connect directly to a known peer to pull or publish files.

### Design comparison

All three sync files between peers without requiring central cloud storage. They differ in how peers are admitted, how they connect, and what they keep locally.

| Design area | Rustle Sync | Resilio Sync | Syncthing |
| --- | --- | --- | --- |
| Open source | Yes. [MPL-2.0](LICENSE). | No. Distributed under a [proprietary license](https://help.resilio.com/hc/en-us/articles/31116248751123-Licensing-in-Resilio-Sync-3-0). | Yes. [MPL-2.0](https://github.com/syncthing/syncthing/blob/main/LICENSE). |
| Maintenance status (2026-12) | **Actively developing** new features and the Rust implementation. | **Infrequent maintenance releases (Personal desktop).** The [official changelog](https://help.resilio.com/hc/en-us/articles/31386579044755-Resilio-Sync-3-0-change-log) lists over a year between 3.1.2 and 3.1.3, with the latter focused on compatibility and fixes. | **Actively maintained.** [v2.2.0](https://github.com/syncthing/syncthing/releases/tag/v2.2.0) shipped on 2026-12-08 with a security fix. |
| Implementation language | Two implementations: Python for validating features, and [Rust](rust/README.md) for production deployments. | Not confirmed in public documentation. | [Go](https://github.com/syncthing/syncthing/blob/main/go.mod) for the core. |
| Joining a folder | Paste a folder key or a link containing it; no device pairing required. | Standard folders use keys; links and QR codes are also available. | Add peers by [Device ID](https://docs.syncthing.net/intro/getting-started.html), then choose which folders each device can sync. |
| Permissions | The key grants read-only or read-write access. No per-member approval or revocation for key-based shares. | [Advanced folders](https://help.resilio.com/hc/en-us/articles/204754679-What-s-the-difference-between-Standard-and-Advanced-folders) support member roles, approval, and revocation. | Device access and [local folder modes](https://docs.syncthing.net/users/foldertypes.html) are separate. Send Only and Receive Only control the local node, not a role granted to a remote member. |
| Discovery and relay | Use known addresses or LAN discovery, or [self-host a single Hub](docs/rustle-sync-hub.md) for tracker, relay, and share-link landing pages. | Uses direct peer connections where possible, with [vendor-provided relay fallback](https://help.resilio.com/hc/en-us/articles/204754779-What-is-a-Relay-Server). | Offers public services and separately self-hostable [discovery](https://docs.syncthing.net/users/stdiscosrv.html) and [relay](https://docs.syncthing.net/users/strelaysrv.html) servers. |
| DHT peer discovery | **Opt in per folder.** Rust and Python peers can find each other through a [BEP 5 DHT](docs/adr/0007-dht-peer-discovery.md) using a self-hosted bootstrap node. No public bootstrap nodes are configured by default. | **Unconfirmed.** Linux 2.8.1 and 3.1.3 rejected the [isolated bootstrap configuration](https://github.com/zhongkechen/rustle-sync/pull/293). | The documented [global discovery protocol](https://docs.syncthing.net/specs/globaldisco-v3.html) looks up device IDs over HTTPS. |
| Vendor-operated servers for folder sync | **Not required.** Peers can sync over the LAN or use known addresses. Tracker and relay are off by default and can be self-hosted. | **Optional for standard folder sync.** Default settings enable Resilio's tracker and relay. With both disabled, reachable peers can sync directly using LAN discovery or known addresses. [Network behavior](https://help.resilio.com/hc/en-us/articles/204754759-What-ports-and-protocols-are-used-by-Sync) | **Not required.** Public global discovery and relays are enabled by default. With both disabled, peers can use LAN discovery or static addresses. [Configuration](https://docs.syncthing.net/users/config.html#config-option-options.globalannounceenabled) |
| Direct transports | TCP and [uTP v1 (BEP 29)](https://www.bittorrent.org/beps/bep_0029.html); no uTP2 or uTP3. | TCP and uTP, including [uTP2 for WAN optimization](https://help.resilio.com/hc/en-us/articles/360001331930-Performance-overview) in Sync. [uTP3 (ZGT)](https://docs.resilio.com/content/jobs/agent_connectivity_map_in_a_job/) is documented for enterprise agents; use in personal Sync was not verified. | [TCP and QUIC](https://docs.syncthing.net/users/firewall.html), not uTP. |
| Selective downloads | Choose files in the Web UI. Optional Linux placeholders show what is missing; start the download in the Web UI. | [Selective Sync](https://help.resilio.com/hc/en-us/articles/205458095-Selective-Sync) integrates placeholders or on-demand downloads into supported desktop and mobile clients. | [Ignore rules](https://docs.syncthing.net/users/ignoring.html) exclude paths from sync rather than offering placeholder-based downloads. |
| Encrypted replicas | An F key lets a peer store and forward ciphertext without decrypting it. | [Encrypted nodes](https://help.resilio.com/hc/en-us/articles/207370466-Encrypted-folders) also use an F key for ciphertext storage. | [Receive Encrypted](https://docs.syncthing.net/users/untrusted.html) keeps ciphertext on an untrusted device, with a per-folder password configured on the trusted side. |
| One-time transfers | Send files using an expiring link without creating a permanent share. | Supports [one-time file sharing](https://help.resilio.com/hc/en-us/articles/115000401010-Sharing-single-file) through links separate from ongoing folder sync. | The core workflow is continuing folder sync, not one-time file delivery by link. |
| Post-quantum cryptography | **Planned.** [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.md) proposes hybrid [post-quantum key exchange](https://www.nist.gov/pqc) for sync connections while preserving interoperability with older peers. [ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.md) proposes a new encrypted share format with hybrid signatures and a ciphertext-only replica key. Both designs need ongoing review as AI-assisted cryptanalysis advances. | No migration roadmap in the [published Sync security guidance](https://help.resilio.com/hc/en-us/sections/201054299-Security-Architecture). | [New device certificates use Ed25519](https://docs.syncthing.net/dev/device-ids.html); post-quantum key exchange is not assessed here. |

> **Disclaimer**
>
> **Rustle Sync** is an independent project and is not affiliated with or endorsed by Resilio Sync’s publisher. The product name is used only to identify the product for comparison and to describe interoperability. This repository does not distribute proprietary source code, binaries, or license material from that product.

## Quick Start

### Installation

Requires Python 3.13 or newer on Linux or macOS. The Python daemon also requires a PSK-enabled OpenSSL build (`python3 -c 'import ssl; print(ssl.HAS_PSK)'` must print `True`). From the repository root:

```sh
python3 -m pip install ./python
```

### macOS App (Apple Silicon / M-series only)

Rustle Sync supports macOS on Apple Silicon (M1/M2/M3/M4, `arm64`) with native FSEvents file change notifications. To build a standalone `.dmg` installer containing `Rustle Sync.app` (menu bar launcher + native `rustle-sync` CLI) on an Apple Silicon Mac:

```sh
brew install openssl@3
bash packaging/macos/build-dmg.sh
```

The script outputs `dist/rustle-sync-<version>-macos-arm64.dmg` and its `.sha256` checksum. Drag `Rustle Sync.app` to `Applications`; the bundled CLI is also available at `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`. GitHub Releases also attach the Apple Silicon `.dmg` built by the `macOS DMG (Apple Silicon)` workflow.

The menu bar app keeps management on loopback. Set a custom port in `webui.listen` in its `config.json`, then restart the daemon from the menu to use that port for the Web UI.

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

Two independent workflows build and smoke-test Linux AMD64 and ARM64 images and push them
to GitHub Container Registry: `ghcr.io/zhongkechen/rustle-sync-python:master` and
`ghcr.io/zhongkechen/rustle-sync-rust:master`. The `master` tag follows the main branch. Publishing a GitHub Release (including
pre-releases) builds the release commit and uses its version tag, such as
`v0.5.0-alpha.1`, without updating `master`. Docker selects the architecture automatically. Sign in to GHCR first if the packages are private.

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
  ghcr.io/zhongkechen/rustle-sync-rust:master
```

Open <http://127.0.0.1:8888/gui/>. Keep the management port bound to host loopback.
Use separate volumes until you [verify both handoff directions](docs/development.md#verify-local-storage)
for the builds you deploy. Only one daemon may own a volume at a time.
Mount directories to sync at additional paths writable by UID 10001.
Either image also accepts `hub`, `cli`, or other Rustle Sync subcommands.

### More Documentation

- [Python command-line usage](python/docs/cli.md): list, pull, resume, publish, and delete files.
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
- [Contributing](CONTRIBUTING.md) covers Rust and Python parity, data safety and verification.

## License

The current source is licensed under the [Mozilla Public License 2.0](LICENSE). 
