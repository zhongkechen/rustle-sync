# Rustle Sync in Rust

This crate builds the native Linux and macOS (Apple Silicon) daemon, Hub, and one-shot CLI. It supports
A/B, G/H, D/E, and F replicas, M-key device linking, and certificate-based
sharing with owner approval and revocation. Peers can synchronize over TCP,
uTP, or a Relay and discover each other through LAN announcements, DHT, or a
Tracker. The management interface includes the browser UI, REST API, and
one-time file transfers.

Python and Rust peers use the same share keys and wire protocol with separate
local state directories. Rust verifies signed manifests and pieces before
installing a file. It retains verified pieces and in-progress block data across
restarts, can assemble a file from complementary peers, and can restore an
offline F replica with the `decrypt` command. Use `migrate` to import supported
shares and verified data from a stopped client's state into a new Rust state
directory. The imported daemon starts paused.

## Install

Install the released crate from [crates.io](https://crates.io/crates/rustle-sync) with stable Rust, a C toolchain, `pkg-config`, and OpenSSL development headers/libraries:

```sh
cargo install --locked rustle-sync
rustle-sync --version
```

Prebuilt standalone Linux binaries, Apple Silicon macOS DMG installers, Homebrew packages, and container images are also documented in the [project README](https://github.com/zhongkechen/rustle-sync#installation).

### Standalone Linux binary

Download the matching `rustle-sync-<version>-linux-x86_64.tar.gz` or `rustle-sync-<version>-linux-aarch64.tar.gz` and its `.sha256` file from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases). Verify with `sha256sum -c <archive>.sha256`, then extract with `tar -xzf <archive>` and run the executable with `--help`. The supported baseline is glibc 2.35 and Linux kernel 5.15 or newer (Ubuntu 22.04+, Debian 12+); musl and RHEL/Rocky 9's glibc 2.34 are not supported by these binaries. OpenSSL, SQLite and the Web UI are bundled. See [daemon deployment](https://github.com/zhongkechen/rustle-sync/blob/master/docs/rustle-sync-daemon.md#standalone-linux-binary-and-systemd) for the supplied non-root systemd service example.

## Start a peer

Use a current stable Rust toolchain and the system OpenSSL development libraries.
Run from the repository root.

```sh
cargo build --locked --manifest-path rust/Cargo.toml
rust/target/debug/rustle-sync serve --storage ./rust-state \
  --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

Register an existing local directory using the management API. Sharing with a
peer that already has a key uses the same request with a `secret` field. New
shares default to D keys. Set `"version":2` for A/B or `"version":4` for G/H.

```sh
curl -fsS http://127.0.0.1:8888/api/v2/folders \
  -H 'Content-Type: application/json' \
  -d '{"path":"/absolute/path/to/share"}'
```

Use the returned folder ID to add the other peer's TCP address.

```sh
curl -fsS http://127.0.0.1:8888/api/v2/folders/FOLDER_ID/knownhosts \
  -H 'Content-Type: application/json' \
  -d '{"host":"192.168.1.10","port":36481}'
```

Pass `--config` with a JSON file to set the allowed `directory_root`, the
`folder_rescan_interval` in seconds, or `webui.api_key` for management
authentication. Send the key in the `X-Api-Key` header. An HTTP listener outside
loopback requires an API key or Basic Auth credentials. Set `webui.force_https`
to use the PEM files configured in `webui.ssl_certificate` and
`webui.ssl_private_key`.

LAN discovery defaults to enabled. Set `"lan_discovery":false` in the daemon
configuration or `"searchlan":false` at folder creation to turn it off. The default
UDP port is 3838. `lan_discovery_mode` selects multicast (1), broadcast (2), or
both (3). IPv6 uses multicast.

Advanced sharing invitations can use LAN or Tracker discovery to find the owner.
The owner still approves each join before the member can synchronize.

## Test against the Python peer

Install the Python reference CLI in a separate virtual environment.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ./python
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --locked --manifest-path rust/Cargo.toml
adapter=rustle_adapter:RustleAdapter
python3 e2e/run.py --profile all \
  --target-adapter "$adapter" --peer-adapter "$adapter" \
  --target-command "$PWD/rust/target/debug/rustle-sync" \
  --peer-command "$PWD/.venv/bin/rustle-sync"
```

The suite starts separate daemon processes and drives their public APIs. It
exercises both ownership directions for standard and certificate-based shares,
device linking, discovery and transport, the Web UI, and recovery across
process restarts. Install Chromium and Node.js for the browser and link tests.
See [end-to-end tests](https://github.com/zhongkechen/rustle-sync/blob/master/docs/development.md#end-to-end-tests) for profiles and case selection.

The current crate is licensed under [MPL-2.0](LICENSE).
