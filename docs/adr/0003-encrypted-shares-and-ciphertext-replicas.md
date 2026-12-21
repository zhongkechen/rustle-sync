# ADR 0003 — Encrypted shares with a ciphertext-only replica key

English | [简体中文](0003-encrypted-shares-and-ciphertext-replicas.zh-CN.md)

**Proposed · 2026-12-12** · Rust and Python. This document uses `v5` as a working name for a new share format. It is not available in either implementation.

## Decision

A user can give an untrusted storage host **one replica key**. The host can verify, store and serve encrypted data. Once it holds a complete snapshot, a reader can recover the files from that host alone, even if every writer is permanently offline. The reader keeps the decryption key on a trusted device throughout recovery.

This preserves the useful behavior of an [F replica](0001-local-storage-format.md#ciphertext-only-f-replicas). **The new format has no D/E/F compatibility requirement.** It has its own keys, share identity, messages, signatures and stored objects. Existing shares continue to work under their current rules. There is no automatic conversion, key reuse, fallback to D/E/F or requirement that an old F node understand the new format.

[ADR 0002](0002-hybrid-post-quantum-transport.md) protects a connection. A storage host is an endpoint and sees everything inside its tunnel. Here, encryption happens **before** transmission and persists across storage, restarts and forwarding. Even a peer claiming to be a writer receives only ciphertext and public verification data on the sync protocol.

[ADR 0001](0001-local-storage-format.md#portable-ciphertext-recovery) protects private node state in the local storage v1 draft. `v5` identifies only the share format. Replicas keep the public descriptor, signed history headers, encrypted inventory and ciphertext references in `.sync/Recovery/`. A trusted device can restore offline with the appropriate share key and a complete replica without the host’s volume key. Unlocking a replica volume grants no read or signing authority for the share.

## Three keys for one share

Each portable key carries a format identifier, a role, a pinned share ID and the secret material for that role. The names below describe capabilities. The exact text encoding remains open.

| Key | Secret material | Allowed operations |
| --- | --- | --- |
| `writer` | Signing private key and read secret `R` | Read, publish changes and deletions, issue reader and replica keys |
| `reader` | Read secret `R` | Verify and decrypt, restore offline, forward signed ciphertext, issue a replica key |
| `replica` | Membership secret `T` only | Connect, verify signatures and ciphertext digests, store, resume and forward encrypted snapshots |

Generate a fresh signing key pair and an independent random 32-byte `R` for each share. A public descriptor contains the format, algorithm suite and complete verification key. Its canonical, domain-separated SHA-256 digest is the share ID. Fetch the descriptor from any source, check it against the ID in the trusted key, then retain it with the replica for offline recovery. Never trust a replacement verification key supplied by the host.

Derive `T` using [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-384. All three roles can prove membership. Only a writer can authorize a new snapshot. Changing a role label, completing a handshake or knowing a content encryption key must never grant signing authority. Neither `R` nor `T` is an input to signing key generation.

The synthetic test inputs below use inclusive hexadecimal byte ranges.

```text
T = HKDF-SHA384(ikm=R, salt=share_id, info=ASCII("rustle-sync/v5/replica"), length=32)

share_id = 00..1f
R        = 20..3f
T        = 857260e14d2e4dab5d39afe0c461869cbc4d560bbe30e8dd941e3a4299bd5089
```

Use separate derivation labels for metadata and file content. Neither uses `T` as key material. Keep `T` private too, since it permits copying and serving ciphertext. Individual revocation is outside this shared-key model. The CLI, management API and Web UI must distinguish all three roles. A replica must never receive a reader or writer key, including via device linking, invitations or recovery requests.

## Membership on the connection

Use the [new share transport minimum](0002-hybrid-post-quantum-transport.md#minimum-transport-for-new-shares)
even when the process defaults to `legacy`. Identify v5 and the pinned share
in its own opening. Refuse an unsupported peer without trying D/E/F. All
roles must prove membership using `T` bound to this connection and share
before exchanging inventory or payloads. Never transmit `T` or infer a
writer role from the proof. Specify and independently review the opening,
proof encoding and shared test vectors before enabling network sync.

## Publish, replicate and restore

1. **Encrypt on the writer.** Encrypt file pieces, names, paths, link targets and private metadata. Use [AES-256-GCM](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.2). Every writer chooses a fresh random 256-bit ID for each immutable object version. Derive separate keys from `R` bound to the share, purpose and version ID. Bind the share, object type, version, piece position and length as associated data. Use unique 96-bit nonces per key. Resume by reusing verified ciphertext. If nonce state is uncertain, start a fresh version.
2. **Sign a complete inventory.** Commit to encrypted metadata, ordered ciphertext digests, lengths and deletion records using a paged hash tree. Sign the [ADR 0004 root record](0004-snapshot-replay-and-rollback-protection.md#signed-history) covering the format, share ID, tree root and ordered parent IDs. Public references let a replica enumerate all required blocks without revealing paths. Signing the root amortizes the signature cost across files. Even a reader able to produce valid encryption tags cannot authorize a new root.
3. **Verify without decrypting.** A replica checks the pinned descriptor, both signatures, parent history, inventory pages and ciphertext blocks. Apply [ADR 0004](0004-snapshot-replay-and-rollback-protection.md#receiving-a-snapshot) before changing the live version, even on a new connection. Store opaque objects and the signed index durably. Mark a snapshot complete only after verifying all referenced data. Advertise partial availability accurately. Missing blocks, eviction and local edits never produce signed deletions. Preserve the last complete snapshot until its replacement commits.
4. **Recover on a trusted device.** A reader or writer can fetch from a restarted replica or open a stopped copy of its descriptor, signed index and payloads offline. Recheck the signature and inventory, verify each block and authentication tag, validate decrypted paths and stage the output before installation. Missing or invalid data must fail recovery without overwriting existing files. A replica key alone must fail before creating plaintext output.

Publish offline recovery data using [ADR 0001 generations](0001-local-storage-format.md#portable-ciphertext-recovery).
A newer verified head can coexist with an older complete generation.
Keep its blocks until the new recovery index is durable. After interruption
or a full disk, test restoration using only the stopped replica and a reader
key. Identify the recovered snapshot and report any freshness uncertainty.

The proposed signature suite uses ML-DSA-65 and Ed25519 together. Require **both** components over the same bound message and reject a missing or invalid component. A future attacker who can forge Ed25519 signatures alone would still need a valid ML-DSA-65 signature. [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html#section-3) defines a composite construction for X.509. Review its use for snapshot signing before fixing the encoding. Generate fresh component keys. Identify snapshots and resume caches by a fixed-length digest of the canonical signed message, excluding signature bytes. Re-signing the same message must not create a new version.

## Limits and implementation impact

- A replica can observe sizes, timing, repeated blocks and availability. It can withhold data or present an older, valid snapshot. A valid signature proves that a holder of the shared signing key authorized a snapshot. It cannot identify an individual writer. An independent checkpoint sets a lower bound for a fresh reader. A peer can still hide newer snapshots. Historical recovery must never lower the live checkpoint.
- [Rust](../../rust/src/folder.rs) and [Python](../../python/rustle_sync/peer.py) currently expect 64-byte manifest signatures. Existing shares use signature hex in partial download paths. A 3,373-byte composite signature makes that layout impractical. Within storage v1, new shares locate resumable data by folder, snapshot message digest, object ID and piece index. Tag records with the share format and bound parser sizes. Keep legacy checks intact and make unsupported formats fail without rewriting state.
- Specify identical key parsing, canonical bytes, key derivation, nonce allocation, limits and storage layout for both implementations before release. Review the signature construction and multi-writer crash recovery. Measure inventory overhead, memory and disk I/O on large shares.

## Acceptance criteria

Extend the [recovery](../../e2e/test_recovery.py) and [persisted-state contracts](../../e2e/test_service_persistence.py) tests with separate new-format fixtures. Run all four Rust/Python peer pairings and validate each target against the new format contract.

- Publish nested, empty and multi-piece files. Stop all writers, restart the replica and recover with a fresh reader using only that replica. Then stop all peers and recover independently using the reader key and then the writer key, without replica volume credentials. Compare paths and bytes. Verify reuse of checked pieces after interruption and source changes.
- Check that replica files, indexes, caches, logs and management responses expose no plaintext names, file contents, read secrets or signing credentials. Reject replica-only decryption and reader or replica attempts to publish, replace or delete files across CLI, API and peer paths.
- Reject changed role tags that attempt escalation, substituted descriptors, single signatures, cross-share blocks, reordered or missing pieces and altered tags. Exercise a valid signed deletion and a crash before commit. Confirm old D/E/F fixtures still pass separately and no mixed-format connection silently downgrades.

## Candidate encrypted object encoding

The internal Rust and Python object helpers implement the following candidate
encoding. No daemon, CLI, HTTP endpoint or share-link parser uses it yet. A
successful object check does not establish publication authority, inventory
completeness or snapshot freshness.

In the table below, concatenation is written `||`. Labels are ASCII, `00`
denotes one zero byte, and share and version IDs are raw 32-byte values. An
immutable object's version is generated at random before the first piece.
The kind is exactly `metadata` or `content`.

| Field | Encoding |
| --- | --- |
| AES key | HKDF-SHA384 with input `R`, salt `share_id`, info `"rustle-sync/v5/object/" \|\| kind \|\| 00 \|\| version_id`, output 32 bytes |
| Nonce | Four zero bytes followed by the zero-based piece index as a big-endian 64-bit integer |
| Additional authenticated data | `"rustle-sync/v5/piece" \|\| 00 \|\| share_id \|\| kind \|\| 00 \|\| version_id \|\| be64(index) \|\| be32(plaintext_length)` |
| Ciphertext object | AES-256-GCM ciphertext followed by the 16-byte tag |
| Public reference | Plaintext length and SHA-256 of the complete ciphertext object, covered by the verified inventory |

A piece may be empty or at most 1 MiB. Reserve the maximum 64-bit index as the
exhausted state. A sealer writes consecutive indexes and abandons the version
on provider failure. After a restart, copy already verified ciphertext
unchanged or create a fresh version; never restart encryption using an
existing version ID. A replica can verify length and digest without `R`, but
must authenticate the inventory before trusting a reference. The common
[object vectors](../../rust/src/encrypted_objects_vectors.json) use public
synthetic secrets only.

Remaining work includes the portable role keys, pinned descriptor and dual
signatures, signed inventory and history admission, network transfers,
on-disk recovery layout, and CLI/API/UI integration. Keep this format
experimental until the full acceptance checks pass in both implementations.

The recovery layout bootstrap creates and syncs only the existing share root's
`.sync/Recovery/blocks` directories, without following symbolic links. With the
share lock held, retrying after interruption is safe and does not replace an
existing selector or payload. This is not a completed or authenticated generation.
