# ADR 0004 — Prevent replay and rollback of signed snapshots

English | [简体中文](0004-snapshot-replay-and-rollback-protection.zh-CN.md)

**Proposed · 2026-12-12** · Rust and Python. Applies to the new encrypted shares in [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md). Neither daemon implements this decision yet.

The experimental ancestry module implements canonical headers, bounded parent traversal the head-decision rules, and the maximal union of local and external checkpoints against already verified evidence. It is not connected to live sync. Signature and inventory verification, protected checkpoint persistence, external checkpoint authentication, and crash-safe installation are still required before this feature can be enabled.

## Decision

A replica can replay a genuine deletion after a writer has recreated the file. Both signatures on the deletion still verify, even over a fresh [ADR 0002 connection](0002-hybrid-post-quantum-transport.md). A node that has seen the recreation must never apply that deletion again.

Include the parent IDs in every signed snapshot. Keep a durable checkpoint of the newest verified snapshots on every known branch. **An automatic update must extend every branch in the checkpoint.** A reader or replica can verify this rule without any signing key. Legacy shares retain the existing [Rust](../../rust/src/folder.rs) and [Python](../../python/rustle_sync/tree.py) per-file ordering rules. Do not accept a legacy manifest as evidence for a new share.

## Signed history

Use the pinned 32-byte share ID from ADR 0003. The 32-byte inventory root commits to the encrypted file inventory and deletion records. Both signature components cover the same `msg` through the ADR 0003 construction. The snapshot ID excludes signature bytes.

```text
G   = SHA256(ASCII("rustle-sync/v5/origin") || 00 || share_id)
msg = ASCII("rustle-sync/v5/snapshot") || 00 || share_id || inventory_root
      || uint16be(parent_count) || sorted_parent_ids
id  = SHA256(msg)
```

Here `00` is one zero byte. Concatenate raw 32-byte parent IDs in strictly increasing byte order. Require at least one parent. The first snapshot on an empty share uses only `G`, a share-specific starting point with no files or authority of its own. Reject duplicate or unsorted IDs, a mix of `G` and real parents, malformed counts, trailing bytes, cycles, foreign shares and invalid signatures. Re-signing the same message yields the same ID.

Request missing signed headers by ID. Verify every path back to a known verified header or `G` before deciding ancestry. A path to one parent alone cannot establish that two branches are concurrent. Bound input sizes, traversal work and pending state. If evidence is missing or a budget is exhausted, defer the decision, keep the current files and fetch more evidence in bounded batches. Never treat a gap as permission to start over.

## Receiving a snapshot

A **head** is a verified snapshot with no known verified descendant. Let `H` be the set of heads for this share, initially `{G}` on first use without an external checkpoint. Verify the descriptor, both signatures, parent history and inventory pages before admitting a candidate. Compare against the latest durable checkpoint under the share's commit lock.

| Candidate relative to `H` | Decision |
| --- | --- |
| Already a head | Keep the checkpoint. Resume missing blocks. Only a sole head can resume a pending install. Never repeat an applied delete or overwrite a later local edit. |
| Strict ancestor of any head | Reject as a live update, even with a valid signature, a later timestamp or a different source. |
| Strict descendant of every head | Replace `H` with the candidate. Install only after verifying the required data and rechecking the destination. |
| Other fully verified history | Keep the maximal heads of the union. Signal a conflict and preserve the working tree. No clock, counter or hash tie-breaker may discard a branch. |

Persist the checkpoint separately from download progress and the last complete snapshot as specified by [ADR 0001](0001-local-storage-format.md#snapshot-checkpoints). While data is missing, keep the previous complete version available for explicit recovery. Do not present it as current. Recheck the heads before installation and publication, including after restart or a source change. A delayed transfer cannot replace a newer decision. Writers must recheck their parents and durably record a signed update before advertising it.

Only a writer may resolve a fork. Reconcile the inventories, surface conflicting edits and sign a new snapshot covering all heads. Preserve signed deletions across merges until explicitly superseded. A concurrent edit and delete require resolution. Recreating a file or reverting its contents creates a new descendant. Eviction, a missing mount and an omitted block never authorize deletion. Readers and replicas may forward conflicting signed histories but cannot merge them.

### Interrupted installation

The applied ID names the last completed installation. The working tree
may contain some paths from a pending target. Keep the per-path evidence
from [ADR 0001](0001-local-storage-format.md#snapshot-checkpoints) across
handoffs. Under the share lock, resolve any interrupted filesystem operation
before continuing. Compare each path with its recorded before and after
state. If neither proves the outcome, block that path and retain local edits.

| Verified heads after the change | Action on the pending plan |
| --- | --- |
| Same sole target | Resume only unfinished operations. Never repeat a completed deletion. |
| Concurrent heads | Suspend the plan, retain completed changes and stop further installs and automatic publication. Keep fetching history needed to resolve the fork. |
| A new sole successor covering all heads | Retire the old plan and persist a replacement in one transaction. Use the recorded result for each completed path and the initial state for untouched paths. Carry forward blocked paths and preserve any subsequent local changes for review. |

Do not roll the directory back to the applied ID or scan a partial install
as new user edits. Commit the new applied ID and index only after all
required paths are reconciled. A pending conflict cannot be cleared by
restart, changing peers or switching implementations.

## Recovery and trust boundaries

- **New device.** A key pins the share identity. Import a checkpoint containing the share ID and head IDs from an independently trusted device to establish a minimum acceptable history. Verify the referenced headers. Combine it with any local checkpoint without dropping a branch. With no prior evidence, label the first verified snapshot as a first-use baseline with unknown freshness.
- **Stopped replica.** Preserve the signed history needed to verify the selected snapshot in `.sync/Recovery/`. An explicit historical restore may write to a separate destination without a volume key. Report the snapshot ID and any known rollback or uncertain freshness. Never lower the live checkpoint, publish the restore or silently switch a sync operation into this mode.
- **Rolled-back volume.** A valid old database can contain an equally valid old checkpoint. To detect this case, keep both the checkpoint and the policy requiring it outside the volume, for example on an independent trusted device. Authenticate the source and require a fresh response to a new challenge when querying it online. When required, verify it before live sync and durably advance it before making a new decision visible. If it is unavailable or ahead of local state, pause live changes until verified history reconciles both copies. Never replace a stronger checkpoint with a restored one.
- **Limits.** A peer can withhold updates. A checkpoint proves a lower bound, never global freshness. An authorized writer can deliberately sign old content as a new change. A shared writer key cannot attribute that action to one device.

[ADR 0005](0005-post-quantum-advanced-sharing.md#authorization-and-file-history) reuses the ancestry and merge rules for `advanced-pq`. Its snapshots have their own domain, device signatures and grant references. Check the signed ACL history as well as the heads before accepting an update. The `v5` message format and digest vectors here apply only to ADR 0003.

Offline writers can create concurrent branches that a single increasing version number cannot represent. Tracking ancestry costs header storage and verification work. See [The Update Framework](https://theupdateframework.github.io/specification/latest/) for the related distinction between rollback and freeze attacks.

## Shared decision vectors

Use synthetic share ID bytes `00..1f` inclusive. For `A B C D M`, form the five roots by repeating each respective byte in `11 22 33 44 55` 32 times. The history is `G → A → B → C` and `A → D`. The merge `M` has parents `D, C` in byte order. These are digest fixtures. Signature and inventory verification are separate prerequisites.

```text
G  a7060f27b26a89c801d7c7eaa1190bbaae38f9a8e7f655c578652bd72209b943
A  2331b2bd777f09cd9b66c43523f90eb29705e955ac6c33c9d99dafcb2ed8f6e7
B  21264087d4bfa81dc48074680f912727b4254bf1554901e2c6a0d70c1fe31300
C  c535a8e29279b096874b151361ed243f4b67b9ff68d0f61a65be3f5ebbc4bfef
D  606554a9b944bdb5821b2714e4f38772c39eba799196064dfd4be94be8d0ccb8
M  7524082dd264a0aa228aa9974df1bf6c5e4066206f28ec1271b2dbca09dcef95
```

| Initial heads | Incoming | Expected heads | Result |
| --- | --- | --- | --- |
| A | B | B | Apply a signed deletion once. |
| B | A | B | Refuse resurrection. |
| B | C | C | Accept explicit recreation. |
| C | B | C | Refuse replay of the deletion. |
| C | C | C | Resume only if needed. |
| C | D | C, D | Preserve concurrent branches. |
| C, D | M | M | Accept the writer's merge. |
| M | D | M | Refuse a superseded branch. |

**Installation vector.** Start with A applied and files `x` and `y`.
B deletes `x` and replaces `y`. Stop after recording the deletion, before
replacing `y`. Receive D after handoff. Expect heads B and D, applied ID A,
`x` absent and `y` unchanged. Recreate `x` locally. On receiving C and then
M, expect heads C and D, then M. Preserve the recreated `x` for review.
Do not mark M applied until the conflict is resolved. Repeat without D or
the local edit. C alone must supersede the pending B plan.

## Acceptance criteria

Run the vectors across all four Rust/Python peer pairs and both [volume handoff directions](../development.md#handoff-checklist). Replay after reconnect, relay changes, eviction and restart. Test a missing parent, altered root, invalid signature component, reversed merge parents, cross-share replay and interrupted installation. Verify that unresolved history causes no live writes. Exercise first use, external checkpoint loss, restoration of an older volume and deliberate export of an older snapshot. Check that the live files, tombstones, heads and published inventory agree after recovery.
