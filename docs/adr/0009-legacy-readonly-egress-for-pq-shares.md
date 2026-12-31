# ADR 0009 — Optional legacy read-only egress for post-quantum shares

English | [简体中文](0009-legacy-readonly-egress-for-pq-shares.zh-CN.md)

**Proposed · 2026-12-31** · Applies to Rust and Python. Neither implementation supports post-quantum shares or legacy read-only egress yet.

## Decision

Allow a **single plaintext-capable node** on a post-quantum share (`v5` from [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) or `advanced-pq` from [ADR 0005](0005-post-quantum-advanced-sharing.md)) to enable an optional, **strictly one-way, node-local legacy read-only egress** backed by the same managed directory, and allow an existing legacy read-write publisher (`A`, `G`, or `D`) to **upgrade in place** to a post-quantum share while **adopting its existing legacy key** as that read-only egress.

Public and semi-public read-only publishers often want to adopt post-quantum shares immediately while giving existing Resilio Sync and older Rustle Sync subscribers a transition window—without forcing existing subscribers to switch keys on day one. Instead of allowing two shares to mount the same directory or weakening the post-quantum protocol itself, the exporting node keeps a legacy signing key (`G`, `A`, or `D`) private to that node—either freshly generated or adopted during an in-place upgrade—and exposes **only the legacy read-only key** (`H`, `B`, or `E`, plus optional `F` when `D/E/F` is selected).

The legacy egress translates committed, verified post-quantum snapshots into legacy per-path signed records and serves them to legacy subscribers. It **never accepts writes, deletions, metadata updates, or ACL changes** from legacy peers, never modifies the working directory, and never relaxes the security requirements of the post-quantum share.

## Scope and eligibility

- **Supported post-quantum source shares:** A connected `v5` share in `writer` or `reader` role, or an enrolled `advanced-pq` share with an active read or write grant where this node holds plaintext files.
- **Supported in-place upgrade sources:** A connected legacy **read-write** share (`A`, `G`, or `D`) upgrading on a single read-write node to `v5` or `advanced-pq` with its existing legacy key retained as the read-only egress. Legacy read-only keys (`B`, `H`, `E`), ciphertext replicas (`F`), device-linking shares (`M`), and one-time transfer jobs cannot upgrade in place.
- **Disallowed sources:** `v5` ciphertext-only `replica` nodes (no read secret `R`), disconnected shares, pending/denied/revoked `advanced-pq` memberships, and legacy shares without performing an explicit upgrade.
- **Revocation and unlinking:** If an `advanced-pq` node is revoked or loses access, immediately terminate active legacy egress sessions and deactivate publication without emitting deletions. Unlinking a share or disabling the egress must never propagate deletions to either side.
- **Single-node ownership:** The egress is a local property of the exporting node, not part of the `v5` or `advanced-pq` wire protocol. Other post-quantum peers need not know it exists.

## Key isolation and legacy profiles

Post-quantum keys and legacy egress keys are always **cryptographically independent**:

- When enabling a **fresh egress** on a post-quantum share, generate the internal legacy write key (`G`, `A`, or `D`) freshly from OS randomness.
- When **upgrading in place** from an existing legacy read-write share (`A`, `G`, or `D`), generate **completely fresh post-quantum keys** (`v5` Ed25519 + ML-DSA-65 + random 32-byte `R`, or fresh `advanced-pq` root/device keys) and adopt the existing legacy write key strictly as the local egress key.
- In both cases, **never reuse or derive** one key family from the other. Compromising the legacy write key must never permit forging post-quantum snapshots, decrypting `v5` payloads, or enrolling in `advanced-pq`.

| Legacy profile | Exposed read-only key | Hash / encryption | Trade-offs |
| --- | --- | --- | --- |
| `G/H` (recommended for fresh egress) | `H` | SHA-256 pieces, plaintext storage | Avoids SHA-1 and re-encryption overhead; requires v4-capable legacy peers. |
| `A/B` | `B` | SHA-1 pieces, plaintext storage | Broadest compatibility with older Resilio Sync clients; uses SHA-1. |
| `D/E/F` | `E` (optional `F`) | SHA-1 pieces, AES-128 path/content encryption | Extra CPU and cache overhead for encrypted streams; use when adopting an existing `D` share or when `E`/`F` keys are specifically needed. |

- **Keep legacy write keys strictly local.** Never sync the internal `G`/`A`/`D` key over the post-quantum share, embed it in post-quantum share keys or invitations, or replicate it via device linking. Sharing one legacy write key across multiple post-quantum writers would cause legacy timestamp/`otime` conflicts across concurrent branches and would make it impossible to revoke a removed `advanced-pq` writer's ability to sign legacy updates.
- **Never expose the legacy write key.** CLI, HTTP API, Web UI, logs, errors, and diagnostics must never reveal the internal `G`/`A`/`D` secret. Only the read-only key (`H`/`B`/`E`, and `F` for `D/E/F`) may be displayed or exported. Put share links' keys in URL fragments only and never log them.
- **Multiple exporters:** If high availability is required, separate trusted nodes may each run an independent egress with its own legacy key; each egress is an independent legacy share.

## In-place upgrade from a legacy read-write share

An operator with an existing `A`, `G`, or `D` read-write share may explicitly upgrade that folder on one read-write node to `v5` or `advanced-pq` while keeping existing `B`, `H`, `E`, or `F` subscribers working without key changes:

1. **Freeze and settle the legacy share.** Stop accepting remote legacy writes and deletions on this folder, settle or abort in-flight downloads, and verify local working files against the persisted legacy index and filesystem fingerprints. Before starting, the operator must retire any other legacy writers that hold the same `A`/`G`/`D` write key.
2. **Generate fresh post-quantum identity and initial snapshot.** Generate new `v5` or `advanced-pq` keys (never derived from the legacy key), re-hash the verified working directory, and build the initial post-quantum snapshot (and initial `advanced-pq` ACL epoch 1) and checkpoint.
3. **Carry over the legacy index monotonically.** Do **not** reset the adopted legacy egress index to empty. Preserve the existing verified legacy `files` entries (including existing signed deletions and version `time`/`otime` counters) and bind that baseline to the initial post-quantum `snapshot_id`. Unchanged files retain their existing legacy signatures and piece metadata so already-synced legacy subscribers do not re-download them, while subsequent post-quantum updates advance monotonically past prior legacy versions.
4. **Commit switchover atomically.** Persist upgrade progress so a crash before commit can roll back cleanly to the frozen legacy share without losing files or emitting deletions. On commit, atomically switch the folder registration in SQLite to the new post-quantum format, attach the adopted legacy key as a strictly one-way read-only egress, and close writable legacy sessions. Never silently fall back to writable legacy mode after commit.
5. **Transition and retire.** Distribute the new post-quantum keys (or invitations) while existing legacy subscribers continue syncing from the unchanged `B`/`H`/`E`/`F` key. Once migration finishes, disable or remove the legacy egress to delete the old `A`/`G`/`D` key and legacy index, leaving a pure post-quantum share.

## Snapshot-driven publication and strict read-only ingress

The post-quantum share remains the sole owner of the working directory, `.sync/ID`, directory watching, selective-sync placeholders (`.rsls`), archives, and atomic file installation. The legacy egress does **not** register an overlapping folder or create a second `.sync/` hierarchy.

1. **Publish only committed post-quantum snapshots.** Project deltas into the legacy per-path index only after the post-quantum share completes [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) / [ADR 0005](0005-post-quantum-advanced-sharing.md) signature checks, [ADR 0004](0004-snapshot-replay-and-rollback-protection.md) ancestry and rollback checks, and durable local installation. Never publish partial downloads, interrupted installation plans, evicted selective-sync placeholders, or unverified local edits.
2. **Pause on post-quantum conflicts.** While the post-quantum share holds multiple unresolved branch heads (`H`) or blocked installation paths, freeze legacy publication and continue serving the last committed legacy state until the conflict is explicitly resolved.
3. **Single-owner monotonic legacy index.** Sign each newly projected file, directory, symlink, supported extended attribute, and verified deletion (`state = 2`) with the exporting node's `peer_id` as `owner` and monotonically advancing legacy version timestamps/counters (strictly newer than any carried-over legacy entry on the same path). Missing mounts, local eviction, unlinking, or disabling the egress must never generate legacy deletions.
4. **Zero duplicate plaintext copies for `G/H` and `A/B`.** Serve verified piece bytes directly from the committed working files after rechecking the file fingerprint/digest before reading. For `D/E/F`, store or generate encrypted streams under daemon-managed storage rather than inside the post-quantum working tree's `.sync/`.
5. **Optional path filter.** Allow an explicit allowlist of relative paths or directory prefixes so a publisher can expose only public read-only subsets to legacy subscribers rather than the entire post-quantum share. When an in-place upgrade applies a narrower filter than the prior legacy share, decide and document explicitly whether newly excluded paths are hidden only from future updates or removed from the legacy egress view (never modifying the post-quantum files).
6. **Reject all legacy writes.** On every legacy connection matching the egress `share_id`, reject or ignore any remote file updates, piece offers, or deletions—including traffic signed by another node that previously held the adopted `A`/`G`/`D` write key. Never modify the local legacy index or the post-quantum working directory in response to legacy peer traffic.

## Transport policy, discovery and management

- **Off by default and explicit opt-in.** Enabling legacy egress—or retaining a legacy key during an in-place upgrade—requires an explicit operator action acknowledging the downgraded security boundary for exported files.
- **Interaction with [ADR 0002](0002-hybrid-post-quantum-transport.md) (`pq_transport`):**
  - The post-quantum share always keeps its mandatory hybrid TLS (`X25519MLKEM768`) and composite-signature requirements.
  - On the legacy egress itself, `legacy` and `prefer` process modes apply normally (so upgraded Rustle Sync readers using the legacy key still negotiate hybrid TLS under `prefer`, while legacy Resilio/Rustle clients use SRP + AES-128).
  - Under process-wide `pq_transport=required`, refuse to enable or serve classical-fallback legacy egress unless an explicit per-egress override (`allow_legacy_transport: true`) is configured. Never silently bypass a `required` transport floor.
- **Discovery and routing:** The egress advertises its own legacy `share_id` using explicit per-egress discovery toggles (LAN, Tracker, [ADR 0007 DHT](0007-dht-peer-discovery.md), Relay, known addresses), keeping sessions, peer rosters, and connection budgets cleanly accounted without mixing legacy and post-quantum sessions.
- **Rotation and retirement:** Rotating an egress generates a fresh internal legacy write key and new legacy `share_id`, invalidating the previous read-only key without touching the post-quantum share. Disabling or deleting the egress closes active legacy sessions, deletes the internal legacy signing key and legacy egress index, and leaves the post-quantum share and working directory untouched.
- **Rust and Python parity:** Both implementations must expose identical CLI, HTTP API, configuration, and Web UI controls to upgrade a legacy read-write share in place and to create, inspect, pause, rotate, and remove a legacy egress, reporting the profile, whether the legacy key was adopted or freshly generated, read-only key, path filter, last projected post-quantum `snapshot_id`, active legacy peers, negotiated transport mode, and an explicit security notice while enabled.

## Local storage extension

Extend the [ADR 0001 v1 storage draft](0001-local-storage-format.md) without changing the primary share's `folders`, `snapshots`, `share_history`, or `acl_history` semantics:

- Store egress configuration, the encrypted/protected node-local legacy write key, path filter, last projected post-quantum `snapshot_id`, upgrade progress state (while an in-place upgrade is running), and legacy per-path signed `entry`/`info` records in dedicated v1 tables keyed by local `folder` ID and egress ID, separate from primary `files`.
- Commit the updated projected `snapshot_id` and derived legacy entries in one SQLite transaction so crashes or Rust↔Python stopped-volume handoffs resume cleanly without re-signing unchanged paths or emitting spurious deletions.
- Removing the folder registration deletes its legacy egress records without cascading into the post-quantum share's anti-rollback history.

## Security boundaries and limitations

- **Confidentiality downgrade ("harvest now, decrypt later"):** Any file delivered over classical SRP + AES-128 (or classical TLS) to a legacy subscriber loses post-quantum transport confidentiality. Use legacy egress only for public or intentionally transition-period data where this trade-off is acceptable, and prefer path filtering when only a subset is public.
- **Prior legacy write-key holders after in-place upgrade:** Because legacy `A`/`G`/`D` keys cannot revoke individual writers, any other node that still possesses an adopted `A`/`G`/`D` write key cannot corrupt the upgraded post-quantum share (this node rejects all legacy writes), but could still publish competing legacy updates directly to legacy read-only subscribers. Retire all other legacy writers before upgrading in place, or rotate to a fresh egress key if prior write-key distribution is uncertain.
- **Legacy subscriber integrity and rollback:** Legacy subscribers verify only 64-byte Ed25519 signatures (plus SHA-1 under `A/B` or `D/E/F`) and lack [ADR 0004](0004-snapshot-replay-and-rollback-protection.md) snapshot history checks. A future quantum attacker or replay adversary can spoof files or replay old signed deletions **on legacy subscribers**. **Never treat a legacy subscriber as a trusted backup or restore source for the post-quantum share.**
- **No per-subscriber revocation:** Legacy `H`/`B`/`E` keys are bearer secrets. If a key leaks, rotate or retire the egress and distribute the new key to authorized subscribers.
- **Cross-file consistency skew:** Post-quantum shares advance atomically by snapshot, while legacy clients pull file-by-file; subscribers may transiently observe a mix of files from consecutive snapshots while catching up.
- **Metadata and filename limits:** Non-UTF-8 raw byte paths or post-quantum-only metadata may be unsupported by some legacy clients; report skipped or unrepresentable paths in diagnostics rather than silently renaming them.
- **Availability dependence:** New legacy updates require the exporting node to be online, although legacy subscribers can still exchange already-signed pieces among themselves once published.

## Rollout and acceptance

This feature depends on `v5` ([ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md)) and/or `advanced-pq` ([ADR 0005](0005-post-quantum-advanced-sharing.md)) and the [ADR 0001](0001-local-storage-format.md) v1 storage extensions. Keep it **experimental and off by default** until both Rust and Python pass all checks.

1. Add shared cases to [`e2e/run.py`](../../e2e/run.py) covering all four Rust/Python pairs (as publisher with legacy egress and as legacy reader), and run separate interoperability checks against supported Resilio Sync versions (recording exact client version, platform, legacy profile, and results).
2. Verify both **fresh egress** and **in-place upgrade from existing `A/B`, `G/H`, and `D/E/F` read-write shares**: start with synced files and signed deletions on an existing legacy read-only peer, upgrade the writer in place to `v5` or `advanced-pq`, verify unchanged files are not re-downloaded by the existing `B`/`H`/`E` peer, and confirm subsequent post-quantum edits, renames, and deletions propagate to both post-quantum peers (over hybrid TLS with composite signatures) and the unchanged legacy read-only peer.
3. Verify **write isolation:** a peer attempting to upload changes or deletions over the legacy egress session—including another peer holding the previously used `A`/`G`/`D` write key—is rejected; the working directory, post-quantum snapshots, and local legacy index remain unchanged.
4. Verify **publication and upgrade safety:** partial post-quantum downloads, interrupted installations, unresolved ADR 0004 branch conflicts, selective eviction, unlinking, disabling the egress, and a crash mid-upgrade never corrupt working files, leave a half-upgraded volume, or emit false legacy deletions.
5. Verify **policy and key boundaries:** reject in-place upgrade on `B`/`H`/`E`/`F`/`M`/job shares and reject egress on `v5` `replica` nodes, revoked `advanced-pq` memberships, or under `pq_transport=required` without explicit override; verify the internal `G`/`A`/`D` write key never appears in API responses, CLI output, Web UI, or logs; verify path filtering excludes non-matching paths from legacy inventories.
6. Verify **rotation, removal, and stopped-volume handoff:** rotating invalidates old read-only keys cleanly; disabling removes legacy state without affecting the post-quantum share; Rust→Python and Python→Rust handoffs preserve the projected `snapshot_id` and legacy index without re-signing unchanged entries.

## Alternatives

- **Allowing two shares to mount the same directory:** Creates `.sync/ID`, staging, archive, and watcher conflicts, and risks laundering legacy writes or replayed deletions into post-quantum snapshots.
- **External one-way export to a separate legacy share directory:** Remains a valid option (as noted in [ADR 0005](0005-post-quantum-advanced-sharing.md#migration-and-limits)) when strict filesystem/process isolation is desired, but requires a second directory, duplicate storage on non-CoW filesystems, and external tooling to avoid copying mid-install states.
- **Accepting Ed25519-only verification inside `v5` or `advanced-pq`:** Still cannot interoperate with existing legacy clients (different transport, manifest, and encryption formats) while undermining the core post-quantum protocol's authenticity guarantees.

No implementation, compatibility, performance or security test results are asserted by this ADR.
