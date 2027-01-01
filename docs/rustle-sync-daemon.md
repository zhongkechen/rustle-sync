# Deploy the daemon

English | [简体中文](rustle-sync-daemon.zh-CN.md)

Install Rustle Sync on Linux or Apple Silicon macOS using one of the [installation channels](installation.md), or build from a checkout (`python3 -m pip install ./python` for Python; see the [Rust daemon guide](../rust/README.md) for a native build). Give each node its own state directory.

```sh
rustle-sync serve --storage "$PWD/.rustle-sync" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

`--listen` sets the address peers use for syncing. The example only accepts local connections; to sync across hosts, bind to an interface you control. `--http` sets the management API and Web UI address, which defaults to `127.0.0.1:8888`. Open `http://127.0.0.1:8888/gui/` to manage shares, view peers, and restore older versions. Keep the management interface on loopback rather than exposing it directly to the internet. Reuse the same `--storage` directory after a restart and restrict read and write access to the service account.

For writable shares, the daemon remembers the actual directory behind the configured path. If a drive is unmounted or a different directory appears at the same path, the daemon stops scanning that share instead of propagating deletions. Restore the original mount to resume. If you intentionally moved the data to a new directory or filesystem, verify the files there before disconnecting and reconnecting the share to the new root.

## Standalone Linux binary and systemd

Download the x86_64 or aarch64 `.tar.gz` and matching `.sha256` from [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases). In the download directory run `sha256sum -c <archive>.sha256` followed by `tar -xzf <archive>` (substitute the actual filename). The bundled binary targets glibc 2.35+ and Linux 5.15+ (Ubuntu 22.04+, Debian 12+; not musl or glibc 2.34 on RHEL/Rocky 9). OpenSSL, SQLite and management assets are embedded.

For long-running service deployment, the archive includes a [reference unit](../packaging/linux/rustle-sync.service). Install the verified executable at `/usr/local/bin/rustle-sync`, create the dedicated non-root user/group `rustle-sync`, and create `/etc/rustle-sync/config.json` readable by that account only and administrators (e.g. mode 0640). Use a writable dedicated `directory_root` such as `/srv/rustle-sync` outside home directories and grant only necessary access. The unit uses `StateDirectory=rustle-sync` and loopback management; configure the sync listener for remote peers if needed. Review and install the example at `/etc/systemd/system/rustle-sync.service`, then as administrator run `systemctl daemon-reload` and `systemctl enable --now rustle-sync.service`. Use `journalctl -u rustle-sync.service` for logs. See the [package instructions](../packaging/linux/README.md) for details.

## Docker Compose

Save the following as `compose.yaml` in a dedicated deployment directory. It uses the published Rust `v0.6.1` image. Do not use `v0.6.0`: that tag's Linux `arm64` Rust image was published incorrectly. The image already runs as UID/GID `10001`, stores state in `/data`, and starts `serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888`. Management listens on all interfaces inside the container so Docker can publish it; keep the host publish on loopback. Binding management to a non-loopback address requires credentials. The image defines no `HEALTHCHECK` and ships no HTTP client such as `curl`.

```yaml
name: rustle-sync

services:
  daemon:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync
    restart: unless-stopped
    user: "10001:10001"
    ports:
      - "127.0.0.1:8888:8888"
      - "36481:36481/tcp"
      - "36481:36481/udp"
    volumes:
      - rustle-sync-data:/data
      - ./rustle-config/rustle-sync.json:/config/rustle-sync.json:ro
      - ./shares:/shares

volumes:
  rustle-sync-data:
```

Create the config file and share directory before the first start. UID `10001` must be able to read the config and write `shares/`. A missing config path becomes a directory mount and the daemon cannot start.

```sh
install -d -m 700 rustle-config
install -d shares
password=$(openssl rand -hex 24)
printf '{"directory_root":"/shares","webui":{"login":"admin","password":"%s"}}\n' "$password" \
  > rustle-config/rustle-sync.json
chmod 0644 rustle-config/rustle-sync.json
sudo chown 10001:10001 shares
docker compose up -d
```

Open <http://127.0.0.1:8888/gui/> and sign in with username `admin` and the generated password. Port `8888` is management; port `36481` is peer sync. In the Web UI, add shares with the **container** path, for example `/shares/photos`. To use the Python image, change the image to `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` and keep a separate state volume. For remote management, keep the loopback publish and use `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`.

A new named volume inherits `/data` ownership from the image. If you bind-mount a host state directory instead, run `sudo chown -R 10001:10001` on that directory. The daemon also binds UDP `3838` for LAN discovery. Docker bridge networking does not reliably forward those LAN packets; use a known sync address, a [self-hosted Hub](rustle-sync-hub.md), or host networking. Host networking disables Compose port publishing, so override the command to `--http 127.0.0.1:8888` if you use it.

View logs with `docker compose logs -f daemon`. Add `--verbose` to the service command when diagnosing connections. To upgrade, stop the stack, back up the config, state volume and shares, change the image tag, then `docker compose pull` and `docker compose up -d`. Do not assume an in-place downgrade is safe. Stop the daemon before copying `/data`; the default volume name is `rustle-sync_rustle-sync-data`. State copies can contain readable keys; see the [threat model](threat-model.md).

If the UI does not load, confirm `docker compose ps` shows `8888` on `127.0.0.1` and that you are not using `8888` as a peer port. If peers stay offline, check TCP/UDP `36481`, known hosts, and NAT. If a share reports a missing mount, restore the original bind mount. Permission errors usually mean a host directory is still owned by your login account. See [create or join a share](rustle-sync-usage.md#create-or-join-a-share).

## Startup configuration

See the [configuration reference](configuration-reference.md) for all startup fields, types, fresh-state defaults, and persisted settings.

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

Authentication is required to bind the management interface to a non-loopback address. Configure `webui.login` with a password, or use `webui.api_key` for REST requests. Use TLS or a controlled tunnel for remote management. Never commit real credentials.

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
- **Across networks:** If one peer is reachable, add its address directly. Otherwise, a [self-hosted Hub](rustle-sync-hub.md) can provide discovery and relay. Tracker and relay are opt-in; a Hub is not required for ordinary sync.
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

## Next steps

Once the node is running, follow the [usage guide](rustle-sync-usage.md) to create a share, join with a key, and verify sync on two nodes. For self-hosted discovery, relay, and link pages, see the separate [Hub guide](rustle-sync-hub.md). For assets, trust boundaries, and hardening, see the [threat model](threat-model.md).

[Back to the documentation index](../README.md#more-documentation)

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
