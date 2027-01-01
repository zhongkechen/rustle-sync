# Rustle Sync user manual

English | [简体中文](user-manual.zh-CN.md)

Start here if you want to use Rustle Sync to synchronize your own files. The
commands and Web UI apply to both implementations unless noted. For a
particular release, use its [release notes](https://github.com/zhongkechen/rustle-sync/releases)
and documentation, not a development branch's feature list.

## Choose an installation

Choose the same published version of Rustle Sync on each device. The Rust
implementation is recommended for production; the Python implementation also
provides a daemon, Web UI, Hub and one-shot CLI and is useful for scripting.
They share the v1 SQLite baseline, but only switch a stopped node between
implementations after [verifying both handoff directions](development.md#verify-local-storage)
for the versions deployed. Never run two daemons on the same state volume.

| Where you want to run it | Installation |
| --- | --- |
| Linux AMD64 or ARM64, without development tools | [Standalone Rust binary](../README.md#standalone-linux-binary-recommended) (recommended) |
| Apple Silicon Mac desktop | [macOS app and bundled CLI](../README.md#macos-app-apple-silicon--m-series-only) |
| Linux/macOS, using Python | [Python 3.13+ / PyPI](../README.md#python-package-pypi) |
| Build your own native executable | [crates.io](../README.md#rust-package-cratesio) or [source checkout](development.md#set-up-a-checkout) |
| Linux containers | [Version-tagged GHCR images](../README.md#docker-linux-amd64--arm64) and [Docker Compose](installation.md#docker-compose) |
| Homebrew | The [project tap](https://github.com/zhongkechen/homebrew-tap) publishes stable releases as a menu bar app cask for Apple Silicon and a standalone Rust CLI formula for macOS and Linux. |
| Windows | Native support is still [tracked separately](https://github.com/zhongkechen/rustle-sync/issues/109); not a supported deployment target yet |

Verify downloaded archives against the supplied SHA-256 checksum and run
`rustle-sync --version` to confirm your installation. If you installed the
macOS app, you can open its Web UI from the menu bar, or invoke its bundled
executable by absolute path. Keep prerelease/experimental deployments separate
from valuable data until you've verified the workflows you need.

## First sync

Try syncing an ordinary file locally before configuring remote networks or
real data. On Linux or macOS, choose the installed executable and run two
daemons from two terminals. The commands below use **fresh, disposable** state
directories, separate ports, and loopback addressing:

```sh
# Terminal A
A_STATE=$(mktemp -d)
A_SHARE=$(mktemp -d)
printf 'Choose this share directory: %s\n' "$A_SHARE"
rustle-sync serve --storage "$A_STATE" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

```sh
# Terminal B
B_STATE=$(mktemp -d)
B_SHARE=$(mktemp -d)
printf 'Choose this share directory: %s\n' "$B_SHARE"
rustle-sync serve --storage "$B_STATE" --listen 127.0.0.1:36482 --http 127.0.0.1:8889
```

1. Open [node A](http://127.0.0.1:8888/gui/) and [node B](http://127.0.0.1:8889/gui/).
   On A, create an ordinary A/B (v2) share of the printed A directory. In Keys
   and settings, copy the read-only B key.
2. On B, join using that key and the printed B directory. Add
   `127.0.0.1:36481` as a known host. The management HTTP ports are **not**
   peer ports.
3. In a third terminal, use the actual printed paths (replace the placeholders):

   ```sh
   printf 'first sync\n' > /path/to/A/demo.txt
   # Once B's Files view shows the file is downloaded:
   cmp /path/to/A/demo.txt /path/to/B/demo.txt
   ```

   No output from `cmp` and exit status zero means the bytes match. If the peer
   stays offline, verify its known host and listener; if a file is missing,
   check scope, permissions, selection mode and the diagnostics view.
4. Stop both daemons cleanly (Ctrl-C in their terminals). Remove only the
   disposable directories you created; never remove real state or a real
   shared directory as a troubleshooting shortcut.

For more detail, see [create or join a share](rustle-sync-usage.md#create-or-join-a-share)
and [verify sync with two local nodes](rustle-sync-usage.md#verify-sync-with-two-local-nodes).

## Deploy and configure

- [Daemon startup and systemd](installation.md#standalone-linux-binary-and-systemd):
  dedicated non-root service account and a private persistent state directory.
- [Container deployment](installation.md#docker-compose): persist `/data`, keep
  the config mount read-only, give UID 10001 access only to intended shares,
  and keep management on host loopback. The shorter `docker run` form is in
  the [README Quick Start](../README.md#docker-linux-amd64--arm64).
- [Configuration guide](configuration.md): file locations, JSONC syntax,
  precedence, secrets, validation, reload behaviour and annotated examples.
  Use `serve --dump-sample-config` for a commented template and
  `serve --config config.json --print-config` to validate it. Do not log
  output containing credentials. Explicit startup CLI options override JSON;
  existing persisted share settings are managed through the Web UI or API.
- [Complete startup field reference](configuration-reference.md): types, fresh-state defaults,
  startup vs persisted settings, aliases and transport/management security notes.
- [Remote management and peer discovery](installation.md#choose-how-peers-connect):
  use loopback management and an SSH tunnel, or explicitly configure
  authentication and TLS for remote access. Keep the state and configuration
  private. Restrict `directory_root` to the folders this service should manage.
- [Self-hosted Hub](rustle-sync-hub.md): configure Tracker, Relay and HTTP
  discovery separately when direct connections are insufficient. Enable each
  desired mechanism on the share.
- [Threat model](threat-model.md): what current releases protect, what they
  do not protect, and deployment hardening. Report vulnerabilities privately
  as described in the [security policy](../SECURITY.md).

| Listener | Typical port | Exposure |
| --- | --- | --- |
| Sync | TCP/UDP 36481 | Reachable by intended peers |
| Local discovery | UDP 3838 | Local network only |
| Management | TCP 8888 | Loopback by default; use a trusted tunnel for remote access |
| Optional Hub Tracker and Relay | TCP 3000 / 3001; Tracker can also use UDP | Intended peers only |
| Optional Hub config/link page | TCP 8080 | Config consumers; publish only the landing page via HTTPS if needed |
| Optional DHT bootstrap | UDP 6881 (example) | Only if deliberately enabled; see [DHT tradeoffs](adr/0007-dht-peer-discovery.md) |

Actual ports depend on your configuration; they are not instructions to open
all these ports publicly.

## Day-to-day workflows

| What you want to do | Guide |
| --- | --- |
| Create/join a share, choose keys, check peers | [Ordinary shares](rustle-sync-usage.md#create-or-join-a-share) |
| Approve individual users or revoke access | [Advanced sharing](rustle-sync-usage.md#advanced-sharing) |
| Link your own devices | [My Devices](rustle-sync-usage.md#automatically-add-folders-on-linked-devices) |
| Select files, evict local copies, use placeholders, or store ciphertext | [What each node keeps](rustle-sync-usage.md#choose-what-each-node-keeps) |
| Pause, resume, limit bandwidth and resume pieces | [Status](rustle-sync-usage.md#check-status-pause-and-resume) and [transfer settings](rustle-sync-usage.md#scanning-bandwidth-limits-and-resuming-from-multiple-sources) |
| Send files once, archive older versions, recover data | [Transfers and archives](rustle-sync-usage.md#file-transfers-archives-and-recovery) and [offline F recovery](../python/docs/cli.md#offline-recovery-from-an-encrypted-replica) |
| Automate one-shot list/pull/resume/publish/delete | [CLI command reference](cli-reference.md), [shared CLI guide](../python/docs/cli.md) |
| Import a stopped client's data | [Migration](../python/docs/cli.md#migrate-a-stopped-clients-state) |
| Inspect a problem or automate management | [Diagnostics](rustle-sync-usage.md#status-and-diagnostics), [management HTTP API](management-api.md#management-http-api), [Python API](management-api.md#python-api) |

## Back up and upgrade safely

Sync is not a backup: a deletion from an authorized writer can propagate.
Keep independent, versioned backups of important files and the complete state
volume. Keep the share-root `.sync` metadata, including `.sync/ID`, with the
share; don't copy just the identity marker into a replacement directory.

Before an upgrade, stop the daemon cleanly (the systemd service, app or
container if used) and make a consistent backup of the configuration, private
state directory and all managed files/replica metadata. Protect state copies
like credentials. Install the matching version from your chosen channel and
verify the executable version. Restart against the original state and mounted
paths. Check device identity, share status, connections and file contents
before trusting the new version with important data. To roll back, stop the
new version and use the matching pre-upgrade backup rather than assuming an
in-place downgrade is safe.

If a share reports an inaccessible or replaced root, restore the original
mount rather than generating a new marker or deleting state. If moving the
directory intentionally, verify the files before explicitly reconnecting the
share. See [mount-loss safety](installation.md#mount-loss-safety) and
[troubleshooting](rustle-sync-usage.md#diagnose-and-report-sync-issues).
