# ADR 0007 — Opt-in DHT peer discovery

English | [简体中文](0007-dht-peer-discovery.zh-CN.md)

**Implemented · 2026-12-21** · Rust and Python

## Decision

**Let each folder opt in to peer discovery over a distributed hash table (DHT).** Two devices on different networks may have changing addresses and no common Tracker. With a reachable bootstrap node, they can use [BEP 5](https://www.bittorrent.org/beps/bep_0005.html) to find each other. Rustle Sync can run that node as part of a [self-hosted Hub](../rustle-sync-hub.md).

Static peer addresses can go stale. In a DHT, peers periodically refresh their own addresses. Once a node learns other reachable contacts, it can continue looking up peers while the original bootstrap node is offline. This flexibility costs periodic UDP traffic and exposes an identifier for each participating share, so discovery is opt-in.

The DHT returns candidate addresses. The normal sync session still authenticates the peer, enforces share permissions and transfers files. If neither peer can connect directly, discovery alone cannot deliver the file. Relay remains a separate option.

## Enabling discovery

| Scope | Behavior |
| --- | --- |
| Daemon | `enable_dht` defaults to `true`, so a UDP listener can be active even when no folder uses DHT. Set it to `false` to disable the node's DHT service. |
| Folder | `searchdht` defaults to `false`. Set it on both peers when creating or joining a folder, or send `{"searchdht":true}` to `PATCH /api/v2/folders/{id}/prefs`. The daemon skips paused folders when scheduling lookups. |
| Startup configuration | `folder_defaults.use_dht` sets the default for new folders. A configured folder can override it with `shared_folders[].use_dht`. |
| Bootstrap | A fresh node has no public seeds by default. Supply `dht_bootstrap_nodes` as a list of `host:port` strings, set `folder_config.dht_nodes`, or fetch `dht_nodes` from a Hub's `/sync.conf` via `sync_conf_url`. |

For a same-host test, start a Hub with only DHT and the configuration endpoint enabled.

```sh
rustle-sync hub --no-tracker --no-relay --no-link \
  --dht 127.0.0.1:6881 --conf 127.0.0.1:8080 --public-host 127.0.0.1
```

On both daemons, set `sync_conf_url` to `http://127.0.0.1:8080/sync.conf` and enable `searchdht` on the same share. For separate hosts, bind and advertise reachable addresses. A node can reuse cached contacts after restart. A fresh node needs a reachable seed.

## Lookup, announcement and privacy

1. The node sends UDP `get_peers` queries using the first 20 bytes of the share ID as `info_hash`. This preserves the 20-byte A/B, D/E/F and M identifiers. For G/H, only the DHT lookup uses the prefix of the 32-byte ID. The persistent [DHT node ID](0001-local-storage-format.md) is separate from both the share ID and sync peer ID.
2. Replies can supply peer addresses and closer DHT nodes. The client follows referrals and uses the responding node's token to send `announce_peer`. The token authorizes an address announcement. It grants no folder access.

DHT participants can correlate the lookup key with network addresses. Queries and announcements omit folder keys, filenames and contents. A self-hosted seed alone cannot restrict who participates. For private discovery, limit network access to trusted peers or a VPN. Disabling a folder's DHT preference cannot recall announcements already cached by other nodes.

## Refresh and UDP port selection

Both [Rust](../../rust/src/daemon.rs) and [Python](../../python/rustle_sync/daemon.py) use a **180-second** DHT refresh interval. Set `dht_refresh_interval` to a number from 0.1 through 86400 seconds to override it. The first lookup can start as soon as the node has an active share and a bootstrap route.

| Configuration with uTP enabled | Socket used by DHT | Port advertised for uTP-only sync |
| --- | --- | --- |
| Omit `dht_port` | Reuse the actual uTP socket, including after a fallback to another UDP port. | `implied_port=1` uses the observed UDP source port. |
| Set `dht_port` to the bound uTP port | Reuse the socket without a second bind. | Same as above. |
| Set `dht_port` to another port or to `0` | Bind a separate UDP socket. Zero selects an ephemeral port. | Advertise the uTP port explicitly. The DHT source port cannot accept uTP traffic. |

With TCP enabled, the node advertises its TCP port regardless of socket sharing. Compare `dht_port` and `udp_port` in `GET /api/v2/client/settings` to check the active bindings.

## Avoiding self connections behind NAT

The daemon checks anonymous DHT candidates against its local listeners and current UPnP or NAT-PMP mapping. The Rustle Sync Hub returns the requester's UDP endpoint in the top-level `ip` field of `get_peers` replies. The daemon reads this optional field only from replies matching its query and the responding node. A Tracker reply can report its observed endpoint in `ea`. The daemon checks both the observed port and the advertised or configured external port on that IP. Other ports on the same IP remain eligible.

An unknown forwarding address can still lead back to the daemon. When the authenticated tunnel greeting contains the local peer ID, the responder rejects it with an `error` carrying its peer ID. The dialer remembers the destination of that socket. The daemon keeps up to 256 endpoints in memory. A confirmed self connection is remembered for one hour and each DHT or Tracker observation for ten minutes. The daemon rechecks cached DHT candidates before listing or dialing them. If neither an address observation nor a handshake identifies an endpoint, it remains a candidate.

## Verification

The [discovery tests](../../e2e/test_discovery.py) cover A/B transfers through Hub bootstrap, shared UDP, UDP port fallback and explicit port selection. For separate sockets the test queries the Hub before the second peer joins, so a reverse connection cannot hide an incorrect announcement. The [G/G test](../../e2e/test_transports.py) verifies file contents in both directions. The [Python suite](../../python/tests/test_dht.py) also covers G/H, D/E, multihop lookup and IPv6.

Run the discovery cases with each Python/Rust pairing using the [E2E runner](../development.md#end-to-end-tests) and `--profile rustle --feature discovery --case '*dht*'`. The transfer cases disable LAN discovery, Tracker and Relay and leave known hosts empty. One case forwards a TCP port back to the daemon and verifies a single dial while a second peer on the same IP delivers a file. Another enables a local Tracker after discovery to check that a late `ea` removes a cached self address. The `v3` [management test](../../e2e/test_management.py) checks local folder and linked-device preferences only.
