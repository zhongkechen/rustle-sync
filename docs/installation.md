# Installation and Running Modes

English | [简体中文](installation.zh-CN.md)

This guide covers all installation channels and basic running modes. For the fastest way to try Rustle Sync (Docker and Homebrew for macOS Apple Silicon), see [Quick Start](../README.md#quick-start).

Choose a published version from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) and use matching release versions across deployment channels. The commands below use `v0.6.1` as an example; replace the version with the published release you choose, and use only assets and packages that are available for that release.

> Stable `v0.6.1` supports Linux (`x86_64` and `aarch64`) and macOS on Apple Silicon (`arm64`). Keep backups before syncing important data and use separate state volumes when testing different implementations. Experimental features and prereleases do not establish stable compatibility guarantees.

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

Keep `$HOME/.local/bin` in your shell's `PATH`. See [daemon deployment](rustle-sync-daemon.md#standalone-linux-binary-and-systemd) for the supplied non-root systemd service example.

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

See [Quick Start — Docker](../README.md#docker-linux-amd64--arm64) for the ready-to-run `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1` (recommended) and `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` container commands. For a restartable Compose deployment, see [daemon Docker Compose](rustle-sync-daemon.md#docker-compose) and [Hub Docker Compose](rustle-sync-hub.md#docker-compose).

## Running Modes

### Daemon Mode

Start a persistent sync node, then open the [Web UI](http://127.0.0.1:8888/gui/):

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

To load a JSON configuration, run `rustle-sync serve --config /path/to/config.json`. See [Deploy the daemon](rustle-sync-daemon.md) for systemd, configuration validation, and management authentication.

### Hub Mode

For self-hosted discovery and relay, start a separate hub with Tracker, Relay, `/sync.conf`, and optional DHT bootstrap:

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

See the [Hub guide](rustle-sync-hub.md) for deployment and landing-page configuration.

[Back to the documentation index](../README.md#more-documentation)
