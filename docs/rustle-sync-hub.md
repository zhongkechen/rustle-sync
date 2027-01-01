# Run a self-hosted Hub

English | [简体中文](rustle-sync-hub.zh-CN.md)

Run `rustle-sync hub` on a host that your sync nodes can reach. A Hub helps peers find each other and can relay traffic when they cannot connect directly. The [daemon](installation.md) still runs on each device that holds shared files. The Hub does not create folders or store copies of your files, and same-LAN or known-address sync can work without it.

The Tracker and Relay limit connections, pending routes, stored discovery records, and output queues. Each Relay peer may hold at most 128 routes, and each client IP may hold at most 512 routes. Unaccepted `CONNECT` routes expire after 15 seconds. The Relay protects an active registration from being replaced: a new `REGISTER` for a live peer ID is rejected, and a replacement is accepted only after the previous connection is gone. Replacement always tears down leftover routes and sends `CLOSE` to the other side. The legacy protocol still does not authenticate claims on an unused peer ID. Restrict these services to trusted networks or a VPN rather than treating the limits as an access-control boundary. Tracker `la` values must be compact addresses of 4, 6, 16, or 18 bytes, and `la_list` may contain at most 16 such addresses. A raw UDP Tracker announcement may refresh an active registration from the same IP address, but only a stream registration can move it to a different address before it expires.

## Try it locally

Install Rustle Sync as described in the [installation guide](installation.md). Start the Hub in one terminal:

~~~sh
rustle-sync hub --tracker 127.0.0.1:3000 --relay 127.0.0.1:3001 --conf 127.0.0.1:8080

# Run in a second terminal
curl -fsS http://127.0.0.1:8080/sync.conf
~~~

The config response should list `trackers` and `relays` with loopback addresses and a `refresh` interval in seconds. Loopback works only on this host. Use `curl -fsS http://127.0.0.1:8080/link -o /dev/null` to check the default share-link landing page separately.

## Make the Hub reachable across hosts

Replace `hub.example.com` with a hostname that resolves to a reachable address from every participating node. This example listens on all IPv4 interfaces. On a private network, prefer binding to the private interface or restricting incoming traffic to your peers. If you use a public HTTPS reverse proxy for config, leave `--conf` on loopback instead and use the HTTPS config URL on the clients.

~~~sh
rustle-sync hub \
  --tracker 0.0.0.0:3000 \
  --relay 0.0.0.0:3001 \
  --conf 0.0.0.0:8080 \
  --public-host hub.example.com
~~~

To keep Hub HTTP on loopback while still advertising Tracker, Relay and optional DHT bootstrap on all interfaces, use:

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

| Service | Default or example port | What peers need |
| --- | --- | --- |
| Tracker | TCP 3000 | Reach this port to discover other peers in the same share. |
| Relay | TCP 3001 | Reach this port when peers need to relay traffic. Allow for relay bandwidth when sizing the Hub. |
| Configuration and link landing pages | HTTP TCP 8080, loopback by default | Reach `/sync.conf` to fetch endpoints and the landing route to open public share links. |
| Optional DHT bootstrap | UDP 6881 in this example | Add `--dht 0.0.0.0:6881` and allow UDP on that port only if you want DHT bootstrap. Nodes also need DHT enabled for the share. |

Raw UDP Tracker registration and lookup remain supported. Datagram responses and DHT
routes are limited per IP, so clients behind the same NAT share those limits.

`--public-host` changes the host advertised in `/sync.conf`, not the bind address or port. Without it, a wildcard IPv4 listener is advertised as `127.0.0.1`. If using NAT or container port forwarding, make the advertised service ports reachable from peers; publishing HTTP through a reverse proxy does not expose the Tracker or Relay ports. Use `--public-host6` if peers also need an advertised IPv6 address. `--refresh` controls endpoint refresh (default 3600 seconds); `--peer-ttl` controls how long Tracker registrations last (default 600 seconds).

## Docker Compose

Save the following as `compose.yaml` in a dedicated Hub directory. It uses the same Rust `v0.6.1` image as the [daemon Compose example](installation.md#docker-compose). Daemon shares leave Tracker and Relay off until you enable them. `rustle-sync hub` starts Tracker on TCP/UDP `3000` and Relay on TCP `3001` unless you pass `--no-tracker` or `--no-relay`. This example starts with those listeners off and publishes only HTTP `8080` on host loopback.

```yaml
name: rustle-sync-hub

services:
  hub:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync-hub
    restart: unless-stopped
    user: "10001:10001"
    command:
      - hub
      - --no-tracker
      - --no-relay
      - --conf
      - 0.0.0.0:8080
    ports:
      - "127.0.0.1:8080:8080"
```

```sh
docker compose up -d
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/link -o /dev/null
```

With Tracker and Relay disabled, `/sync.conf` returns empty `trackers` and `relays` lists. To let peers discover each other or relay, use this service definition instead:

```yaml
name: rustle-sync-hub

services:
  hub:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync-hub
    restart: unless-stopped
    user: "10001:10001"
    command:
      - hub
      - --tracker
      - 0.0.0.0:3000
      - --relay
      - 0.0.0.0:3001
      - --conf
      - 0.0.0.0:8080
      - --public-host
      - hub.example.com
    ports:
      - "3000:3000/tcp"
      - "3000:3000/udp"
      - "3001:3001/tcp"
      - "127.0.0.1:8080:8080"
```

Replace `hub.example.com` with a name every peer can resolve. Then enable Tracker and Relay on each share that should use them. Optional DHT bootstrap needs `--dht 0.0.0.0:6881` and published UDP `6881`. Keep Hub HTTP on loopback and terminate TLS on a reverse proxy; the Hub does not terminate TLS. Publishing HTTP through a proxy does not expose Tracker or Relay.

```caddy
hub.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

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

If other hosts must fetch `/sync.conf` without a proxy, publish `8080:8080` instead of the loopback mapping and restrict that port to your peers. Upgrade by stopping the stack, changing the image tag, then pulling and starting again. Use `docker compose logs -f hub` for logs.

## Connect daemons to the Hub

Fetch `/sync.conf` from a **different** host and check that the addresses it returns are reachable from there. Merge the following into each daemon's existing JSON and restart it with `rustle-sync serve --config /path/to/config.json`. These example values use the HTTP listener on a trusted network:

~~~json
{
  "sync_conf_url": "http://hub.example.com:8080/sync.conf",
  "folder_defaults": {
    "use_tracker": true,
    "use_relay": true
  }
}
~~~

These defaults apply when a new share does not explicitly specify the settings. For shares created or joined through the Web UI, check Tracker and Relay in the form; for existing shares, enable them in sync preferences. For a startup `shared_folders` entry, the per-share keys are `use_tracker` and `use_relay_server`, rather than `folder_defaults.use_relay`. Merely setting the config URL does not enable either feature on a share.

When a share uses Tracker discovery, the default `"tracker_mode": "ha"` queries every configured Tracker (up to 16 entries) and combines the discovered endpoints. Explicit `"tracker_mode": "lb"` selects a single endpoint by the existing share hash; only use it when your Trackers share the same peer roster or intentionally shard shares. Relay endpoint selection is unchanged.

DHT is independent of Tracker and remains opt-in per share. A `sync.conf` without `dht_nodes` does not bootstrap DHT. Supply your own `"dht_bootstrap_nodes": ["bootstrap.example.com:6881"]` or explicitly opt in to the public Mainline routers with `"dht_bootstrap_nodes": ["public"]`. No public bootstrap service is contacted by default; enabling public DHT can disclose the share's discovery identifier and endpoint to DHT participants.

To verify Tracker discovery, join the same test share on two nodes, temporarily remove known peer addresses and disable LAN discovery and DHT for that share, then confirm that the peers connect and a small test file arrives. To verify Relay separately, test on a network where direct peer connections are unavailable but both nodes can reach the Hub. Check the peer connection type and the file contents: a successful direct transfer does not exercise the relay. Keep the test on disposable shares.

If the Hub config is unreachable, check the HTTP listener, firewall and proxy first. If it loads but peers do not appear, check the advertised addresses, peer access to TCP 3000, and each share's Tracker setting. If they appear but a transfer stalls, check direct peer reachability or TCP 3001 and the Relay setting. Use `rustle-sync hub --help` for the full list of options.

## Self-host the share-link landing page

The hub serves the link page at `/link` (also `/`) by default, on the same listener as `/sync.conf`. Use `--link-path` to serve an additional custom path without changing existing links. A link-only hub can run without a tracker or relay:

~~~sh
rustle-sync hub --no-tracker --no-relay --conf 127.0.0.1:8080 --link-path /shares/open
rustle-sync serve --link-url https://links.example.com/shares/open
~~~

Point the domain at a TLS reverse proxy and forward the landing path unchanged to the Hub. The Hub does not terminate TLS; an explicit HTTP URL can be used on loopback. The page includes its own static assets, so a reverse proxy rule need only forward the landing path, not separate asset routes. Do not expose the daemon's management listener as the public link site. Use `hub --no-link` to keep only `/sync.conf`, or `--no-conf` to turn off the HTTP listener.

For JSON startup configuration, set `"link_url": "https://links.example.com/shares/open"`. `serve --link-url` overrides JSON. The scheme, port and explicit path are used as configured, including an explicit `/` or trailing slash. The old `--link-domain` and `link_domain` still work; when you omit the path, it defaults to `/link`, and a bare hostname uses HTTPS. A URL cannot contain credentials, a query, or a fragment. The setting controls new links; when omitted, newly generated one-time file links retain their existing URI scheme.

- **Folders:** In the sender's Web UI, generate a read-only or read/write link in the folder's details. The recipient pastes it into **Add folder → Join**. The management API accepts `POST /api/v2/folders/{id}/link` (read-only by default, optional `hosts` and `readonly`), and `POST /api/v2/folders` with the local `path` plus the folder URL in `link` or `secret`. Hosts embedded in the link are kept and merged with any additional `known_hosts`; an empty `known_hosts` list does not discard them. Folder links carry the chosen share key, so there is no separate per-invite expiration, approval, or revocation.
- **One-time file transfers:** Generate and receive links in the existing file-transfer screen. The public URL retains the job's expiration, file metadata, and any specified direct peer addresses.
- **Existing app invitations:** The landing page can hand a legacy fragment link to an installed client via `btsync:` after the recipient clicks. This is not a compatibility claim for advanced-share invitations, approval, or other upstream services.

Link data belongs after `#` so it stays in the browser, not in HTTP requests. The landing page has no database, uploads, or third-party assets. Keep the complete URL private like a key. Neither client needs to fetch the landing page to join; file bytes still travel through the normal peer connection or relay. Configure discovery or supply a reachable peer address if the peers are not on the same LAN.

See the [threat model](threat-model.md) for what a Hub operator can observe and for deployment limits.

[Back to the documentation index](../README.md#more-documentation)
