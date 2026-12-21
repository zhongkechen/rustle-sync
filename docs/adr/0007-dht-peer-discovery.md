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
3. With TCP enabled, the node advertises its TCP port. For uTP-only sync, omit `dht_port` to share the uTP socket. Then `implied_port=1` tells the receiving node to use the observed UDP source port, including after a local port conflict. Check `dht_port` and `udp_port` in `GET /api/v2/client/settings`.

DHT participants can correlate the lookup key with network addresses. Queries and announcements omit folder keys, filenames and contents. A self-hosted seed alone cannot restrict who participates. For private discovery, limit network access to trusted peers or a VPN. Disabling a folder's DHT preference cannot recall announcements already cached by other nodes.

## Implementation differences

The [Rust daemon](../../rust/src/daemon.rs) and [Python daemon](../../python/rustle_sync/daemon.py) use different default refresh intervals (180 and 300 seconds respectively). Set `dht_refresh_interval` explicitly for a common schedule. Use explicit seed addresses across implementations. Only [Python](../../python/rustle_sync/dht.py) expands the `public` preset.

**Use a shared UDP socket for uTP-only sync.** In a Linux loopback test with uTP on port 29601 and DHT on 29602, the bootstrap node recorded 29601 for [Rust](../../rust/src/daemon/discovery.rs) and 29602 for [Python](../../python/rustle_sync/dht.py). Python still sets `implied_port=1` with separate sockets, which can direct a peer to the DHT listener. Omit `dht_port` to avoid this mismatch.

## Verification and interoperability

On Linux at [`3f53293`](https://github.com/zhongkechen/rustle-sync/tree/3f53293e368514d01ec78031bddf2c46aeb810ff), each of the four Python/Rust pairings passed three [discovery tests](../../e2e/test_discovery.py) and one [bidirectional transfer test](../../e2e/test_transports.py) (16 runs total). Three A/B cases cover Hub configuration, shared UDP and UDP port fallback. G/G verifies file contents in both directions. The [Python suite](../../python/tests/test_dht.py) also covers G/H, D/E, multihop lookup and IPv6.

DHT peer discovery belongs to the Rustle Sync extension profile. Start with fresh state, disable LAN discovery, Tracker and Relay and leave known hosts empty. Use the [E2E runner](../development.md#end-to-end-tests) with `--profile rustle --feature discovery --case '*dht*'`. The `v3` [management test](../../e2e/test_management.py) checks local folder and linked-device preferences only.

In [same-version tests](https://github.com/zhongkechen/rustle-sync/pull/293), Resilio Sync 2.8.1 and 3.1.3 on Linux accepted `use_dht=true` but rejected `folder_config.dht_nodes`. A/B transfers succeeded only after adding known addresses. DHT interoperability with these clients remains unconfirmed. The tests did not join the public DHT.
