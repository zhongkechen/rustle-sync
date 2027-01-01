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

## Project Overview

Rustle Sync is a fully open-source peer-to-peer (P2P) file synchronization tool. It keeps folders in sync across devices without a central server or cloud account, with a built-in web interface in 10 languages for setting up and managing sync.

![Rustle Sync demo: create an encrypted share, copy the key, paste it on another device, and sync files](docs/assets/demo.gif)

- **Create or join a share easily.** Choose a folder to create a share key. On another device, simply paste the key and choose a local folder to join, with no separate device pairing. The key grants read-only or read-write access.
- **Send files once.** Create an expiring link without setting up a permanent share.
- **Resume interrupted transfers.** Pick up where you left off, even from another peer that has the same file version.
- **Selective sync.** Sync only the files you need. You can also keep a ciphertext-only replica or restore older versions when archiving is enabled.
- **Connect across networks.** Discover peers on your local network or host your own discovery and relay service when direct connections aren't possible.
- **Interoperate with some Resilio Sync standard shares.** Connect directly to a known peer to pull or publish files.

## Quick Start

New to Rustle Sync? Follow the [user manual](docs/user-manual.md) from installation to your first verified sync and production deployment.

Stable `v0.6.1` supports Linux (`x86_64` and `aarch64`) and macOS on Apple Silicon (`arm64`). Keep backups before syncing important data and use separate state volumes when testing different implementations.

### Docker (Linux `amd64` / `arm64`)

```sh
install -d -m 700 rustle-config &&
  printf '{"webui":{"login":"admin","password":"%s"}}\n' "$(openssl rand -hex 24)" > rustle-config/rustle-sync.json &&
  chmod 0644 rustle-config/rustle-sync.json &&
  docker run -d --name rustle-sync \
    -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
    -v rustle-sync-data:/data \
    --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
    ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
```

Open <http://127.0.0.1:8888/gui/> and sign in with username `admin` and the generated password in `rustle-config/rustle-sync.json`. Keep the management port bound to host loopback, and mount directories to sync at paths writable by UID 10001.

### Docker Compose (Linux `amd64` / `arm64`)

Save the daemon example from [Installation and deployment — Docker Compose](docs/installation.md#docker-compose) as `compose.yaml`, create the config file and `shares/` directory described there, then run `docker compose up -d`. The example uses the Rust `v0.6.1` image, persists `/data` in a named volume, publishes sync ports `36481/tcp` and `36481/udp`, and keeps the management UI on `127.0.0.1:8888`. For a self-hosted Hub, use [Hub Docker Compose](docs/rustle-sync-hub.md#docker-compose). Do not use `v0.6.0`.

### macOS app (Apple Silicon / M-series only)

```sh
brew install --cask zhongkechen/tap/rustle-sync
```

Need the **direct `.dmg` download**, **standalone Linux binary**, **PyPI**, **crates.io**, **macOS app details**, **Docker Compose**, or **daemon deployment** instructions? See [Installation and deployment](docs/installation.md), [daemon Docker Compose](docs/installation.md#docker-compose), and [Hub Docker Compose](docs/rustle-sync-hub.md#docker-compose).

## Design Comparison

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

## More Documentation

### User guides

- [User manual](docs/user-manual.md): step-by-step guide from installation to your first verified sync and production deployment.
- [Installation and deployment](docs/installation.md): standalone Linux binary, macOS app details, Homebrew, PyPI, crates.io, daemon mode, systemd, [Docker Compose](docs/installation.md#docker-compose), ports, backup, and troubleshooting.
- [Configuration guide](docs/configuration.md): startup file locations, JSONC syntax, precedence, secrets, validation, and annotated examples.
- [Startup configuration reference](docs/configuration-reference.md): per-key types, fresh-state defaults, aliases, and persisted settings.
- [Use a running node](docs/rustle-sync-usage.md): create and join shares, download selectively, restore files, and verify sync with two local nodes.
- [Advanced sharing](docs/rustle-sync-usage.md#advanced-sharing): invitations, approvals, and per-member permissions.
- [Hub guide](docs/rustle-sync-hub.md): self-host Tracker, Relay, DHT bootstrap, the share-link landing page, and [Docker Compose](docs/rustle-sync-hub.md#docker-compose).
- [Command-line usage](python/docs/cli.md): shared Rust/Python `cli`, `decrypt`, and `migrate` commands (list, pull, resume, publish, delete, offline F-replica recovery, and state migration).
- [API reference](docs/management-api.md): management HTTP API (authentication, REST status, configuration, shares and transfers) and the Python Client API.
- [Threat model](docs/threat-model.md): assets, trust boundaries, shipped protections, and known limitations.
- [Security policy](SECURITY.md): supported versions and how to report a vulnerability privately.

### Development & contributing

- [Development and tests](docs/development.md): local setup, end-to-end tests, and storage checks.
- [Contributing](CONTRIBUTING.md): Rust and Python parity, data safety, and verification.
- [Architecture decision records (ADRs)](docs/adr/README.md): index of storage, transport, post-quantum sharing, authentication, and discovery design records.

## License

The current source is licensed under the [Mozilla Public License 2.0](LICENSE).
