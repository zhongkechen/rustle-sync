# Run with Docker Compose

English | [简体中文](docker-compose.zh-CN.md)

Use the Compose files in this repository when you want a restartable Linux container instead of a long `docker run` command. The examples pin the published `v0.6.1` images. Prefer `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1`. Do not use `v0.6.0`: that tag's Linux `arm64` Rust image was published incorrectly. Keep backups before syncing important data, and use a separate state volume for each implementation.

Copy [`compose.yaml`](../compose.yaml) and, if needed, [`compose.hub.yaml`](../compose.hub.yaml) into a dedicated deployment directory. Do not store persistent state only inside a source checkout.

The published images already run as UID/GID `10001`, keep state in `/data`, and use this daemon command:

```text
serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888
```

The process listens on all interfaces **inside** the container so Docker can publish ports. Host publishing still keeps management on loopback. Binding management to a non-loopback address requires credentials, so the container will not start without a login or API key in the config file. The images define no `HEALTHCHECK` and ship no HTTP client such as `curl`; use `docker compose ps`, logs, and the management UI to confirm the node is up.

## Quick start

Install Docker Engine with the Compose plugin. In an empty deployment directory that contains `compose.yaml`:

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

Open <http://127.0.0.1:8888/gui/> and sign in with username `admin` and the generated password. The password is stored in `rustle-config/rustle-sync.json`; keep that file private. UID `10001` must be able to read the bind-mounted config, which is why the example uses mode `0644` on a file that still lives in a `0700` directory.

To use the Python image instead of Rust, set `RUSTLE_SYNC_IMAGE=ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` in the environment or an `.env` file beside `compose.yaml`. Do not point two running daemons at the same state volume.

## Directory layout and permissions

| Host path | Container path | Purpose |
| --- | --- | --- |
| named volume `rustle-sync-data` | `/data` | Node identity, share keys, indexes, and other daemon state |
| `./rustle-config/rustle-sync.json` | `/config/rustle-sync.json` (read-only) | Startup JSON, including management credentials |
| `./shares` | `/shares` | Directories you intend to sync |

`directory_root` is set to `/shares` so the Web UI path browser stays inside the mounted share tree. Add more bind mounts if you need other host directories, and keep every share path inside a directory UID `10001` can read or write.

The image creates `/data` owned by `10001:10001`. A new named volume inherits that ownership. If you replace the named volume with a host bind mount, create the directory first and run `sudo chown -R 10001:10001 /path/to/state`. Share directories need the same ownership, or another mode that lets UID `10001` write. A permission error on first start is usually a host directory that is still owned by your login account.

Create `rustle-config/rustle-sync.json` as a regular file before `docker compose up`. If the host path is missing, Docker creates a directory at that mount point and the daemon cannot read its configuration.

## First login and remote management

The Compose file publishes `127.0.0.1:8888:8888`. From the Docker host, open <http://127.0.0.1:8888/gui/>. Port `8888` is the management UI and API. Port `36481` is the peer sync listener. Do not enter `8888` as a known-host or share port.

To manage a remote node without publishing the UI on a LAN or public address, forward the loopback port over SSH from your workstation:

```sh
ssh -N -L 8888:127.0.0.1:8888 user@node.example.com
```

Then open <http://127.0.0.1:8888/gui/> on the workstation. Keep the remote Compose publish on `127.0.0.1`. See the [daemon guide](rustle-sync-daemon.md#choose-how-peers-connect) for the same tunnel with a native install.

## Add a share

1. Create a directory under the host `shares/` folder, or `chown` an existing directory to `10001:10001`.
2. In the Web UI, choose **+ Add Share** and enter the **container** path, for example `/shares/photos`, not the host path.
3. Copy a read-only key for a recipient that only needs to receive files.
4. On another node, join with that key and a local directory. On the same LAN, leave LAN discovery enabled only if it can actually reach the other peer; otherwise add the peer's **sync** address (`host:36481`) under **Known Hosts**.

See [create or join a share](rustle-sync-usage.md#create-or-join-a-share). Tracker and Relay stay off for a new share until you enable them. A Hub is optional.

## Ports, LAN discovery, and host networking

The default Compose file publishes:

| Host publish | Container listener | Purpose |
| --- | --- | --- |
| `127.0.0.1:8888` | TCP `8888` | Management UI and API |
| `36481/tcp` | TCP `36481` | Peer sync |
| `36481/udp` | UDP `36481` | Peer uTP |

The daemon also binds UDP `3838` for LAN discovery (multicast `239.192.0.0` and local broadcast). Docker bridge networking does not reliably forward those LAN packets, even if you publish `3838/udp`. Peers on another host should use a reachable sync address, a [self-hosted Hub](#self-hosted-hub), or host networking.

Host networking (`network_mode: host`) lets the container share the host's LAN sockets, which can restore LAN discovery. It also disables Compose port publishing: the management listener would then be the image default `0.0.0.0:8888` on the host unless you override the command to `--http 127.0.0.1:8888`. Host networking is a Linux-only trade-off. Prefer bridge networking plus known hosts or a Hub unless you have confirmed that LAN discovery is required and management remains on loopback.

`use_upnp` stays off unless you enable it. Open only the ports intended peers need.

## Logs and verbose diagnostics

```sh
docker compose logs -f daemon
```

For connection, reconcile, and incoming file-offer summaries, replace the service command so it keeps the image defaults and adds `--verbose`:

```yaml
command:
  - serve
  - --config
  - /config/rustle-sync.json
  - --storage
  - /data
  - --listen
  - 0.0.0.0:36481
  - --http
  - 0.0.0.0:8888
  - --verbose
```

Then run `docker compose up -d`. Review logs before sharing them. Keep share keys, passwords, and tokens out of excerpts.

## Upgrade

1. Stop the stack with `docker compose stop`.
2. Back up the config file, the state volume, and the share directories.
3. Edit the image tag in `compose.yaml` to the new published version. Do not use `v0.6.0`.
4. Run `docker compose pull` and `docker compose up -d`.
5. Confirm the node identity, shares, peers, and a test file before relying on the new version.

Roll back by stopping the new container and restoring the matching pre-upgrade backup. Do not assume an in-place downgrade is safe. Use separate state volumes when testing Rust and Python.

## Back up the state volume

Sync is not a backup. Stop the daemon, then copy the complete `/data` volume, including SQLite sidecar files. One way to do that:

```sh
docker compose stop
docker run --rm \
  -v rustle-sync_rustle-sync-data:/data:ro \
  -v "$PWD/backup:/backup" \
  debian:bookworm-slim \
  tar -C /data -czf /backup/rustle-sync-data.tgz .
docker compose start
```

The volume name is `COMPOSE_PROJECT_NAME` plus `_rustle-sync-data`. The default project name is `rustle-sync`. Confirm it with `docker volume ls`. Also back up `rustle-config/rustle-sync.json` and the share directories, including each share's `.sync` metadata.

State files and state backups can contain readable share keys and device private keys. Current releases do not encrypt local state at rest. Protect those copies like credentials. See the [threat model](threat-model.md).

Do not copy a running SQLite database file by itself, and do not delete the volume to "reset" a node unless you intend to destroy that node's identity.

## Self-hosted Hub

[`compose.hub.yaml`](../compose.hub.yaml) runs the Hub from the same Rust image. The Hub does not store share files. Daemon shares leave Tracker and Relay **off** until you enable them in the share settings or `folder_defaults`.

`rustle-sync hub` starts Tracker on TCP/UDP `3000` and Relay on TCP `3001` unless you pass `--no-tracker` or `--no-relay`. The Compose example starts with both listeners disabled and publishes only HTTP `8080` on host loopback:

```sh
docker compose -f compose.hub.yaml up -d
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/link -o /dev/null
```

With Tracker and Relay disabled, `/sync.conf` returns empty `trackers` and `relays` lists. That is enough for a private landing page. To let peers discover each other or relay:

1. Set `RUSTLE_HUB_PUBLIC_HOST` to a hostname or address every peer can resolve. Without `--public-host`, a wildcard listener is advertised as `127.0.0.1`.
2. Replace the Hub `command` and `ports` with the commented Tracker/Relay block in `compose.hub.yaml`.
3. Publish `3000/tcp`, `3000/udp`, and `3001/tcp`. Tracker uses the same port number for TCP and UDP.
4. On each daemon, set `sync_conf_url` and enable Tracker and Relay for the shares that should use them.

Optional DHT bootstrap needs `--dht 0.0.0.0:6881` and a published UDP `6881`. Leave it off unless you intend to run it.

Publishing HTTP through a reverse proxy does not expose Tracker or Relay. Keep Hub HTTP on loopback and terminate TLS on the proxy. The Hub does not terminate TLS itself.

Caddy example for the landing page and `/sync.conf`:

```caddy
hub.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

nginx example:

```nginx
server {
  listen 443 ssl;
  server_name hub.example.com;
  # ssl_certificate and ssl_certificate_key belong here.
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
  }
}
```

If daemons on other hosts must fetch `http://hub.example.com:8080/sync.conf` without a proxy, publish `8080:8080` instead of the loopback mapping, and restrict that port to your peers. See the [Hub guide](rustle-sync-hub.md) for daemon JSON, advertised addresses, and landing-page paths.

## Troubleshooting

**Permission denied on `/data`, `/shares`, or the config file.** Confirm the process is UID `10001` with `docker compose exec daemon id`. `chown` host share directories to `10001:10001`. The config file must be readable by that UID. A missing config file becomes a directory mount and fails at startup.

**Management UI does not load.** Use <http://127.0.0.1:8888/gui/> on the Docker host, or the SSH tunnel above. `docker compose ps` should show `8888` published on `127.0.0.1`. A request without credentials returns HTTP 401.

**Peers stay offline.** Check that the other node can reach TCP and UDP `36481`, not `8888`. Add a known host if LAN discovery cannot cross the container bridge. Across NAT, use a reachable address or enable Tracker/Relay on both the Hub and the share. Confirm `/sync.conf` advertises the public host and ports, not `127.0.0.1`.

**Share reports a missing or replaced mount.** Restore the original bind mount at the same container path. Do not delete `.sync/ID` or recreate the directory as a troubleshooting shortcut. See [mount-loss safety](rustle-sync-daemon.md).

**Hub `/sync.conf` lists no Tracker or Relay.** The default Hub Compose command passes `--no-tracker` and `--no-relay`. Enable those listeners and set `--public-host` before expecting discovery.

**Compose starts a directory instead of the config file.** Stop the stack, remove the accidental `rustle-config/rustle-sync.json` directory if it contains no data you need, create the JSON file, and start again.

[Back to the documentation index](../README.md#more-documentation)
