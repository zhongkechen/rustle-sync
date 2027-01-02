# Threat model

English | [简体中文](threat-model.zh-CN.md)

This page describes the security properties of **currently shipped** Rustle Sync behavior, verified against the code and documentation in this repository. It is written for operators and reviewers. It is **not** a substitute for an independent security audit. This repository does not record that such an audit has been performed.

For vulnerability reporting, see [SECURITY.md](../SECURITY.md). For planned designs that are **not implemented**, see the [ADR index](adr/README.md).

Rustle Sync is an independent project and is not affiliated with or endorsed by Resilio Sync's publisher. Mentions of that product below are limited to public design comparison and documented interoperability.

## Assets

| Asset | Where it lives |
| --- | --- |
| User files and folder names | Share directories on each node that holds plaintext |
| Share keys and invitations | Operator copies; daemon state; management API/Web UI responses |
| Device and advanced-share private keys | Daemon state volume |
| Management credentials | Startup configuration; operator password stores |
| Node identity and signed history | `--storage` volume and share-root `.sync/` metadata |
| One-time transfer jobs and links | Daemon state; the complete transfer link |
| Discovery metadata | LAN, Tracker, DHT, and Relay observers |

Sync is not a backup. An authorized writer can delete or replace files, and those changes can propagate. Keep independent backups of important files and of the complete state volume. Treat state copies as credentials.

## Actors and trust boundaries

| Actor | Trust assumption |
| --- | --- |
| Operator of a node | Trusted to hold that node's keys, state, and management access |
| Peer that holds a share key | Trusted only for the capability that key grants |
| Advanced-share member | Trusted only after owner approval, and only for the granted role |
| Network observer | Untrusted. Can see addresses, timing, and handshake metadata |
| Self-hosted Hub operator | Untrusted for file contents. Trusted only as a discovery/relay helper the operator chose |
| Tracker, Relay, DHT participant, landing-page host | Same as the Hub operator for the services they run |
| Other local users and local malware | Untrusted. Current local state is not encrypted at rest |
| Management Web UI / API client | Trusted only after the configured authentication, or on loopback when no credentials are configured |

Trust boundaries:

1. **Share key possession** is the capability boundary for standard shares.
2. **The encrypted peer tunnel** is the confidentiality boundary against network observers and the Relay, after the handshake.
3. **The Hub** is outside the file-storage boundary. It does not hold user folders.
4. **The management listener** is a separate port from the peer sync port.
5. **The local machine** is a boundary only if the operating system already isolates other users and processes from the daemon's files.

## What each surface protects

### Share keys (read-write and read-only)

Standard shares use key families `A/B` (v2), `G/H` (v4), and encrypted `D/E/F`. New shares default to `D/E/F`. The `M` key links the operator's own devices and is not a folder invitation.

**Protected**

- Joining a standard share requires the corresponding key. There is no separate device-pairing step.
- A read-only key (`B`, `H`, or `E`) cannot publish changes or deletions. Both implementations enforce this with the key's write capability.
- After the SRP handshake, standard-share tunnel traffic is encrypted with session keys derived from the share secret. A network observer who does not complete that handshake does not receive file contents from the tunnel.
- `D/E` peers store encrypted path names and file contents. `A/B` and `G/H` peers store plaintext files.

**Not protected**

- **Key possession is the capability.** Anyone who obtains a read-write key can publish changes and deletions. Anyone who obtains a read-only key can read the share.
- Standard shares have **no per-member revocation**. Removing one recipient requires creating a new share with a new key and redistributing keys to remaining members. Folder share links carry the chosen key and have no separate per-invite expiration, approval, or revocation.
- The opening handshake sends the share identifier in plaintext before SRP completes. Observers can see that identifier, peer addresses, and timing.
- `A/B` and `G/H` do not encrypt file contents at rest on a peer that holds those keys.
- Current transport uses classical SRP and, for enrolled advanced members, mutual TLS. Hybrid post-quantum key exchange is planned in [ADR 0002](adr/0002-hybrid-post-quantum-transport.md) and is not shipped.

Advanced shares are a separate model: an invitation lets a recipient **request** access. The owner approves, changes, or revokes each member. Members use a root certificate, per-identity access certificates, a signed ACL, and mutual TLS. Discovery alone does not grant access. Post-quantum advanced sharing is planned in [ADR 0005](adr/0005-post-quantum-advanced-sharing.md) and is not shipped.

### F key (ciphertext-only / untrusted replica)

**Protected**

- An `F` key lets a peer store and forward ciphertext. The `F` peer does not receive the encryption key used by `D` and `E`.
- An `F` key alone cannot decrypt the replica. Offline recovery requires a matching `D` or `E` key on a trusted device.
- Selective sync is unavailable for ciphertext-only `F` shares.

**Not protected**

- The `F` host can see ciphertext names, sizes, timing, and the fact that it holds a replica. It is an untrusted storage replica, not a confidential archive against traffic analysis.
- Anyone who later obtains a `D` or `E` key can decrypt a complete replica. Protect those keys separately from the `F` host.
- Recovery verifies signed entries. A valid signature does not prove that the replica is complete or current.
- On volumes with `NAME_MAX=255`, some long plaintext names cannot be stored as ciphertext names. See the [usage guide](rustle-sync-usage.md#choose-what-each-node-keeps).

The new encrypted share format in [ADR 0003](adr/0003-encrypted-shares-and-ciphertext-replicas.md) is proposed and is not available in either implementation.

### One-time expiring share links

One-time file transfers create a temporary job and a link. They do not create a permanent folder share.

**Protected**

- The sender can set a lifetime. The default `share_file_ttl` is 259200 seconds (3 days). The daemon expires a job after that time and rejects an expired receive link.
- Browser links put the job secret in the URL fragment (`#...`). The landing-page server does not receive the fragment in the HTTP request.
- A receive link must include a positive file count (`fc`).

**Not protected**

- The complete link grants access to the files until it expires. Anyone who obtains the unexpired link can receive the files.
- `share_file_ttl` of `0` means no expiration.
- Parsers also accept a query string for compatibility. Prefer links that keep the secret in the fragment, and never paste a complete link into an issue or log.
- Expiration stops the sender from serving the job. It does not erase copies a recipient already downloaded.

Folder links are different: they carry a long-lived share key and do not expire on their own.

### Hub: Tracker, Relay, DHT bootstrap, and share landing page

Tracker and Relay are **off by default** on each share (`folder_defaults.use_tracker` and `folder_defaults.use_relay` default to `false`). Setting `sync_conf_url` alone does not enable them. A Hub is optional. Same-LAN or known-address sync can work without it.

**Protected**

- The Hub does not create folders or store copies of user files. File bytes travel through a peer connection or through the Relay as tunnel traffic.
- The landing page has no database, uploads, or third-party assets. Link secrets stay in the URL fragment, so the landing-page host does not receive the share key in the HTTP request.
- Relay registration of a live peer ID is rejected until the previous connection is gone. Tracker address fields are length-checked. These are resource limits, not an access-control boundary.
- Per-folder DHT is opt-in (`searchdht` defaults to `false`). A fresh node has no public DHT bootstrap seeds by default.

**Not protected**

- A Tracker operator sees share identifiers, peer IDs, announced addresses, and request timing. Tracker messages are not a confidential channel for file contents, and they are not end-to-end encrypted discovery.
- A Relay operator sees peer IDs, client IP addresses, connection timing, and traffic volume. After the share handshake, the Relay forwards encrypted tunnel bytes; it does not receive the share key. The opening handshake still exposes the share identifier.
- The legacy Relay protocol does not authenticate a claim on an unused peer ID. Restrict Tracker and Relay to trusted networks or a VPN.
- DHT participants can correlate the lookup key (the first 20 bytes of the share ID) with network addresses. Queries omit folder keys, filenames, and contents. A self-hosted seed cannot restrict who else participates. Disabling DHT later cannot recall announcements already cached by other nodes.
- `enable_dht` defaults to `true`, so a node may have a DHT UDP listener even when no folder uses DHT. That listener is not the same as enabling discovery on a share.
- The Hub HTTP listener does not terminate TLS. Publish the landing page through HTTPS if it must be reachable beyond loopback. Do not expose the daemon management listener as the public link site.
- Hub `/sync.conf` can advertise Tracker, Relay, and optional DHT endpoints to anyone who can fetch it.

### Management port, Web UI, and API

**Protected**

- The management listener defaults to `127.0.0.1:8888`. The peer sync port is separate.
- Binding management to a non-loopback address requires credentials (`webui.login` with a password, or `webui.api_key`), except for the official container images. Their default command listens on `0.0.0.0:8888` so Docker can publish the port. The documented host-network command binds management to `127.0.0.1:8888`.
- If credentials are configured, authentication is required even from loopback.
- Management requests with a different `Origin` are rejected.
- REST tokens minted by `GET /token` last 30 minutes and are not renewed by use.
- The daemon bounds concurrent management connections and uses idle timeouts so a stalled client cannot freeze the API.

**Not protected**

- With **no** configured credentials, management access is allowed from loopback. Loopback is not an access boundary on a shared computer. Official container images also allow that passwordless mode for Docker-forwarded requests whose `Host` header is loopback.
- The management port must not be exposed publicly. Use an SSH tunnel, or configure authentication **and** TLS (or another trusted tunnel) for remote access.
- `webui.force_https` enables TLS and does not itself provide authentication.
- Compatible `webui.password_hash` values are a salted SHA-256 digest, not a modern password KDF, and are not a substitute for TLS.
- Management API responses can contain share keys. Do not paste raw responses into issues.
- The official container images have no Web UI password by default. Their default command listens on `0.0.0.0:8888` **inside** the container. The documented host-network command binds management to `127.0.0.1:8888`. If you publish the default listener, publish it only as host loopback, for example `-p 127.0.0.1:8888:8888`. If the Web UI port is exposed beyond localhost or a trusted network, set a password.
- [ADR 0006](adr/0006-web-ui-form-login.md) proposes a default Web UI login form. Neither daemon implements that proposal yet. Current password configurations use HTTP Basic authentication for the dashboard.

### Local state and storage

**Protected**

- The daemon expects a private `--storage` directory reused across restarts.
- `directory_root` restricts management path browsing and selection. The default `/` is not a confinement boundary; operators should set a dedicated root.
- Share-root `.sync/ID` and volume identity checks pause a share if the mount disappears or is replaced, instead of treating missing files as deletions.
- Diagnostic history does not record credentials or request bodies. It may include relative file paths.

**Not protected**

- **Current volumes and backups may contain readable keys.** Folder records in the v1 SQLite database store the share `key` in JSON. Transfer-job records also store job keys. There is no `volume.key` unlock file in current builds.
- Local storage encryption and key protection are planned in [ADR 0001](adr/0001-local-storage-format.md) and are **unimplemented**. Until that ships, do not describe state volumes as encrypted at rest.
- Anyone who can read the state directory, a state backup, or a configuration file that contains `shared_folders[].secret` or `master_secret` can recover those keys.
- `A/B` and `G/H` share directories contain plaintext files. `D/E` directories contain ciphertext that those peers can decrypt. Archives under `.sync/Archive` follow the same local trust as the share root.
- POSIX owner mapping (`posix_fs_acl_mode` 1 or 2) should be enabled only if every writer is trusted. A writer can designate local accounts, including privileged accounts.

## Shipped protections and planned work

| Topic | Current release | Planned, not shipped |
| --- | --- | --- |
| Local storage | Shared v1 SQLite baseline. Keys are recoverable from the volume. | [ADR 0001](adr/0001-local-storage-format.md) protected layout, `volume.key`, and local encryption |
| Peer transport | Classical SRP tunnels; advanced members use mutual TLS | [ADR 0002](adr/0002-hybrid-post-quantum-transport.md) TLS 1.3 with X25519MLKEM768 |
| Encrypted shares | Shipped `D/E/F` ciphertext replicas | [ADR 0003](adr/0003-encrypted-shares-and-ciphertext-replicas.md) new `v5` format |
| Snapshot rollback | Legacy per-file ordering | [ADR 0004](adr/0004-snapshot-replay-and-rollback-protection.md) signed parents and durable checkpoints, for the new share format |
| Advanced sharing | Shipped invitations, approval, roles, and revocation | [ADR 0005](adr/0005-post-quantum-advanced-sharing.md) `advanced-pq` |
| Web UI login | HTTP Basic Auth when a password is configured | [ADR 0006](adr/0006-web-ui-form-login.md) form login |
| DHT | Implemented, opt-in per folder | — |
| QUIC | TCP and uTP v1 | [ADR 0008](adr/0008-quic-direct-transport.md) |
| Legacy read-only egress from PQ shares | Not applicable until PQ shares exist | [ADR 0009](adr/0009-legacy-readonly-egress-for-pq-shares.md) |

Do not treat a **Proposed** or **Draft** ADR as shipped behavior.

## Deployment hardening

- Bind management to loopback. Do not publish the management port on a public interface.
- For containers, keep management on loopback. The documented host-network command binds `127.0.0.1:8888`. If you publish the default listener instead, use `-p 127.0.0.1:8888:8888` or an equivalent loopback publish. Persist `/data`. Mount only the directories UID 10001 should read or write. The Compose example in [installation and deployment](installation.md#docker-compose) follows the same rules.
- Give the daemon a dedicated non-root account. Restrict the state directory and configuration file to that account and administrators.
- Set `directory_root` to the folders this service should manage.
- Leave Tracker, Relay, public DHT bootstrap, and UPnP off unless you intend to use them. `use_upnp` defaults to `false`.
- Keep share keys, passwords, API keys, tokens, and complete share links out of logs, `--print-config` output, issues, and commits.
- Prefer read-only keys for recipients that only need to receive. Use an `F` key only for a host that should not decrypt.
- Use advanced sharing when you need per-member approval or revocation.
- Verify release archives against the published SHA-256 checksums.
- Keep independent backups. Protect state backups like credentials.

## Known limitations

- No independent security audit is recorded in this repository.
- Local state is not encrypted at rest.
- Standard shares cannot revoke one member without rotating the share key.
- Tracker, Relay, and DHT reveal metadata to the operators and participants of those services.
- The Relay legacy protocol does not authenticate unused peer IDs.
- Classical cryptography is used on current share protocols; harvest-now-decrypt-later resistance is planned, not shipped.
- Windows native synchronization is not a supported deployment target.
- macOS release builds may be ad-hoc signed and not notarized; verify the official source and checksum.
- Compatibility with third-party clients is limited to the share types and versions documented in the release notes and usage guides.

## Related documents

- [Security policy](../SECURITY.md)
- [Documentation index](../README.md#more-documentation)
- [Installation and deployment](installation.md)
- [Hub guide](rustle-sync-hub.md)
- [Configuration guide](configuration.md)
- [Configuration reference](configuration-reference.md)
- [DHT privacy tradeoffs](adr/0007-dht-peer-discovery.md)
- [ADR index](adr/README.md)

[Back to the documentation index](../README.md#more-documentation)
