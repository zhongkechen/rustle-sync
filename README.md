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

Rustle Sync is a fully open-source peer-to-peer (P2P) file synchronization tool. It keeps folders in sync across devices without a central server or cloud account, with a built-in web interface for setting up and managing sync.

![Rustle Sync demo: create an encrypted share, copy the key, paste it on another device, and sync files](docs/assets/demo.gif)

- **Open source.** Rustle Sync is licensed under [MPL-2.0](LICENSE). Python is used for feature validation; the [Rust implementation](rust/README.md) is the production daemon.
- **Create or join a share easily.** Choose a folder to create a share key. On another device, paste the key and choose a local folder to join, with no separate device pairing. The key grants read-only or read-write access. [Advanced shares](docs/rustle-sync-usage.md#advanced-sharing) add per-member approval, roles, and revocation.
- **Send files once.** Create an expiring link without setting up a permanent share.
- **Resume interrupted transfers.** Pick up where you left off, even from another peer that has the same file version.
- **Selective sync.** Sync only the files you need, with ignore rules and Web UI selective downloads. Optional `.rsls` placeholders on Linux and macOS show files that have not been downloaded yet. You can also restore older versions when archiving is enabled.
- **Sync across networks without vendor servers.** Peers find each other over the LAN or [DHT](docs/adr/0007-dht-peer-discovery.md), and you can [self-host a tracker and relay](docs/rustle-sync-hub.md).
- **Ciphertext replicas.** An F key lets a peer store and forward ciphertext without decrypting the folder.
- **Resilio Sync interoperability.** Direct connections to a known peer can pull or publish files for some standard shares.
- **Transports.** Direct connections use TCP and [uTP v1 (BEP 29)](https://www.bittorrent.org/beps/bep_0029.html). QUIC is planned in [ADR 0008](docs/adr/0008-quic-direct-transport.md). Full post-quantum protection is planned in [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.md) and [ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.md).

If you are comparing tools: Resilio Sync is proprietary, enables vendor tracker and relay by default, and supports TCP plus uTP/uTP2/uTP3. Syncthing is open source under MPL-2.0, joins peers by device ID, and enables public discovery and relay by default. Syncthing supports ignore rules, but not one-time file links or placeholder-based on-demand downloads.

> **Disclaimer**
>
> **Rustle Sync** is an independent project and is not affiliated with or endorsed by Resilio Sync’s publisher. The product name is used only to identify the product for comparison and to describe interoperability.

## Quick Start

New to Rustle Sync? Start from the [documentation index](#more-documentation) to find the installation, configuration, and usage guides.

Stable `v0.6.1` supports Linux (`x86_64` and `aarch64`) and macOS on Apple Silicon (`arm64`). Keep backups before syncing important data and use separate state volumes when testing different implementations.

### Install

Docker (Linux amd64/arm64):

```sh
docker run -d --name rustle-sync \
  --network host \
  -v rustle-sync-data:/data \
  ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1 \
  serve --config /config/rustle-sync.json --storage /data \
    --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

Host networking lets LAN discovery work. Published ports are ignored in that mode, so `--http 127.0.0.1:8888` keeps the Web UI on the local machine. Host networking is fully supported on Linux only; Docker Desktop on macOS and Windows uses a different network model.

macOS (Apple Silicon):

```sh
brew install --cask zhongkechen/tap/rustle-sync
open -a "Rustle Sync"
```

This starts `Rustle Sync.app` in the menu bar, launches the daemon, and opens the Web UI at <http://127.0.0.1:8888/gui/>. You can also open **Rustle Sync** from Applications, or choose **Open Web UI** from the menu bar.

Need the **direct `.dmg` download**, **standalone Linux binary**, **PyPI**, **crates.io**, **macOS app details**, or **daemon deployment** instructions? See [Installation and deployment](docs/installation.md).

### Create a simple share

1. Open the Web UI at <http://127.0.0.1:8888/gui/> and select **+ Add Share → Create Share**. Enter an **Absolute local directory path**. For a first test, use an empty directory, uncheck **Allow non-empty directory (force)**, and select **Create & Add**. On Docker, that path is inside the container.
2. Open the share’s **Keys & Settings** and **Copy** the current key. Use **Read-only key (RO)** if the other device should only receive files.
3. On the second device, select **+ Add Share → Join with key or link**, paste the key, and choose a different absolute directory. Keep **LAN discovery** enabled on a local network.

The directory path is on the machine running the daemon. For share types, known hosts, and a two-node check, see [Create or join a share](docs/rustle-sync-usage.md#create-or-join-a-share).

## More Documentation

Start here to find the guide for installing, configuring, or using Rustle Sync. Use the documentation for the release you deploy.

### Install and deploy

- [Installation and deployment](docs/installation.md): install a published build, start a daemon, and run it as a service or container.
- [Configuration guide](docs/configuration.md): startup file locations, JSONC syntax, precedence, secrets, validation, and examples.
- [Startup configuration reference](docs/configuration-reference.md): per-key types, fresh-state defaults, aliases, and persisted settings.
- [Rust daemon guide](rust/README.md): native crate build, Hub, and one-shot CLI.

### Use a running node

- [Use a running node](docs/rustle-sync-usage.md): create and join shares, download selectively, restore files, and verify sync.
- [Advanced sharing](docs/rustle-sync-usage.md#advanced-sharing): invitations, approvals, and per-member permissions.
- [Hub guide](docs/rustle-sync-hub.md): self-host Tracker, Relay, DHT bootstrap, and the share-link landing page.

### Automate

- [CLI command reference](docs/cli-reference.md): shared `serve`, `hub`, and one-shot command flags.
- [Command-line usage](python/docs/cli.md): one-shot list, pull, resume, publish, delete, offline recovery, and migration.
- [Management HTTP API reference](docs/management-api.md): authenticated REST status, configuration, share and transfer automation.
- [Python API](python/docs/python-api.md): use Rustle Sync from Python.

### Security

- [Threat model](docs/threat-model.md): assets, trust boundaries, shipped protections, and known limitations.
- [Security policy](SECURITY.md): supported versions and private vulnerability reports.

### Development

- [Development and tests](docs/development.md): local setup, end-to-end tests, and storage checks.
- [Contributing](CONTRIBUTING.md): Rust and Python parity, data safety, and verification.
- [Architecture decision records](docs/adr/README.md): storage, transport, sharing, authentication, and discovery design records.

## License

The current source is licensed under the [Mozilla Public License 2.0](LICENSE).
