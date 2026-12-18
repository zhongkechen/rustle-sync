# ADR 0005 — Post-quantum advanced sharing

English | [简体中文](0005-post-quantum-advanced-sharing.zh-CN.md)

**Proposed · 2026-12-12** · Rust and Python. Neither daemon implements `advanced-pq` yet. The names below describe the design. Wire encodings and cryptographic constructions still need review.

## Decision

Support two protocols in one daemon. **Pin one protocol per share.** A user can keep a folder shared with existing Resilio Sync peers and create a separate folder that requires post-quantum protection. Both retain owner approval, read-only and read/write roles, demotion and revocation.

| Share | Existing peer | Upgraded peer |
| --- | --- | --- |
| `advanced` | Keep existing invitations, credentials, ACLs and file signatures, subject to the configured transport policy. | Use the same format even when both peers can negotiate hybrid TLS. |
| `advanced-pq` version 1 | Cannot enroll, read or publish. Reject the connection. | Require hybrid TLS, mutual proof of identity and both signature components throughout. |

Offer `advanced-pq` by default for new shares in the creation UI, with an explicit compatibility choice. Preserve existing unqualified API and CLI calls. Before creating a share, new clients must check daemon support, request the chosen protocol explicitly and verify it in the response. Show the stored protocol on creation, join and inspection. If unavailable, report the reason and never silently create a legacy share.

In [Python](../../python/rustle_sync/advanced.py) and [Rust](../../rust/src/advanced.rs), the root certificate determines the current share ID and the public keys determine the member ID. Changing either in place breaks identity. A hybrid connection alone still leaves RSA authorization and Ed25519 file signatures exposed to future forgery. Accepting a legacy signature as an alternative would let a forger bypass the new checks.

## Trust and key separation

Generate fresh keys for each share. Pin an immutable descriptor containing the protocol, version, algorithm suite, a random 32-byte share nonce and the owner's two authority public keys. Compute the share ID as SHA-256 over a dedicated domain label and the canonical descriptor. Changing the root or suite creates a new share.

| Key purpose | Holder | Authorized use |
| --- | --- | --- |
| `authority` | Owner only | Sign invitations, enrollment decisions, device credentials and access control list (ACL) revisions. |
| `access` | Each device, including the owner's | Prove possession of the enrolled device identity on this connection. |
| `file` | Each publishing device | Sign file snapshots, deletions and merges under an active write grant. |

Use independent **Ed25519 and ML-DSA-65** keys for each purpose. Require both signatures on the same canonical statement under the pinned pair. Bind the protocol, version, suite, share ID and purpose to each statement. Reject missing, substituted, malformed or unsupported components. Use separate domains for identities, grants, ACLs and snapshots. Derive record IDs from the canonical signed message with SHA-256, excluding signature bytes.

Assign one stable member ID across a member's separately approved devices. The owner binds each device ID to a member, its public keys and its role. A new device or replacement key requires fresh approval. A member-wide revocation covers every device. A read-only device can authenticate but cannot issue a grant or publish, even if it generates its own signing keys. Keep each device's signing keys private to that device. The shared writer key in [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) would prevent independent revocation.

See [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for ML-DSA. [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html#section-3) defines a composite construction for X.509. Review its applicability separately for application messages. A signed certificate alone cannot prove possession of both keys on a live connection.

## Invitations and connections

1. **Pin the invitation.** Use a distinct link type that a legacy parser cannot accept. Deliver it through an authenticated channel. Keep the secret in the URL fragment. Never log the link or secret. The owner signs the share ID, root fingerprint, suite, invitation ID, expiry, one-use limit and a commitment to an independent random 32-byte secret. Check the descriptor against the trusted invitation. A self-consistent replacement link from an attacker establishes no trust.
2. **Open a dedicated connection.** Use a distinct, bounded opening on direct TCP. Discovery and routing hints convey no authority. For enrollment and every subsequent connection require the [ADR 0002](0002-hybrid-post-quantum-transport.md) security level `required` regardless of process defaults. Verify the actual TLS 1.3 group [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html#section-4). Disable early data and resumption. Never retry through legacy SRP, the old invitation handler or classical-only TLS.
3. **Bind the proofs to this session.** Authenticate the owner's device against the pinned root before sending applicant details. Bind both parties' proofs to their roles, IDs, fresh challenges, the request, negotiated parameters and the [TLS channel binding](https://www.rfc-editor.org/rfc/rfc9266.html#section-2). Use one authentication exchange per connection. Close it when that protocol session ends. Use the binding only to identify the channel. The applicant proves possession of the proposed private keys and knowledge of the invitation secret without sending the secret. A forwarded proof must fail on a different connection.
4. **Require approval.** Atomically reserve the invitation for the first verified request. An authenticated retry by the same applicant can recover the pending or final decision. Reject a different applicant, an attempt to approve an expired invitation or a replay. Verify the owner's decision as specified below. Approval binds the device credential to an owner-signed checkpoint covering both the ACL tip and the minimum snapshot heads. Supply the signed history needed to verify both. Verify them before granting access.
5. **Authenticate enrolled peers in both directions.** Verify credentials, both access proofs and effective membership. Permit only bounded exchange of signed authorization evidence while reconciling stale ACLs. Release no file names, inventories or blocks until authorization succeeds. Recheck on retries, source changes and ACL updates. Stop affected transfers and invalidate sessions on revocation. A network error cannot revoke a member.

### Enrollment decisions

The protocol pinned to the share determines how the applicant verifies a decision. Only legacy `advanced` may accept an explicit unsigned Resilio rejection for a pending application. Such a rejection carries no independent proof of the owner's decision. An `advanced-pq` applicant must never fall back to legacy processing, including on retry, reconnect or restart.

For **both approval and denial**, the owner signs one canonical statement with its Ed25519 and ML-DSA-65 `authority` keys. Bind the decision value, protocol, version, suite, share ID, invitation ID and applicant device public keys under a dedicated enrollment decision domain. The applicant must match the statement to its outstanding request and verify **both signatures** against the authority keys pinned by the invitation. An authenticated channel alone cannot establish the decision.

On completion, atomically persist the verified outcome and consume the invitation secret. A verified denial is terminal and grants no access. If either signature is missing, invalid or bound to another request, report a verification error. Leave the application and its credentials unchanged. A timeout, disconnect, expired invitation or missing pending request cannot establish denial.

## Authorization and file history

Keep two linked histories per share. Serialize ACL changes at a single owner. Writers may still edit concurrently.

- **ACL.** The owner signs the initial revision at `epoch` 1. Each signed successor includes the next epoch, previous revision digest, membership, device keys, role changes, grant IDs and revocations. Verify every link back to the pinned root or a trusted checkpoint. Fetch gaps in bounded batches. Reject rollback. On conflicting valid branches, preserve evidence and pause changes for owner resolution. Never choose by timestamp or highest number alone.
- **Snapshots.** Each writer signs the inventory root covering file metadata, SHA-256 content digests and deletions, ordered parent IDs, member and device IDs, write grant ID, ACL epoch and digest. Verify the grant against that exact revision and check subsequent restrictions. A read grant permits fetching and forwarding verified data only. It cannot authorize a change, deletion or merge. Apply the [ADR 0004 ancestry and merge rules](0004-snapshot-replay-and-rollback-protection.md#receiving-a-snapshot) under separate `advanced-pq` domains. Never accept a legacy manifest or a `v5` signature as a parent or grant.
- **Closing a grant.** When demoting or revoking a writer, the owner signs the set of accepted snapshot heads at the cutoff in the ACL revision. Only those heads and their verified ancestors can justify past writes under the closed grant. Reject later or unseen writes outside that history even if backdated. A new grant gets a fresh ID. An unrelated ACL change leaves a continuously valid grant usable.

Apply a verified revocation immediately even if snapshot evidence is missing. Defer disputed installs. If an offline branch falls outside the cutoff, preserve the edits and previous checkpoint, flag the conflict and stop automatic publication. On explicit resolution, retain the excluded branch as evidence outside the live history. A current writer may reapply reviewed edits in a fresh snapshot extending every eligible head. Never silently discard a known branch or admit an invalid parent.

Persist the ACL tip and snapshot heads together under the [ADR 0001 v1 storage rules](0001-local-storage-format.md#advanced-shares). Recheck both under the share lock before serving, publishing, replacing or deleting files. A trusted external checkpoint must cover both histories to detect restoration of an entire old volume. Follow [ADR 0004 recovery rules](0004-snapshot-replay-and-rollback-protection.md#recovery-and-trust-boundaries) if that checkpoint is required but unavailable.

## Migration and limits

This procedure moves a share from `advanced` to `advanced-pq` within the
same [v1 storage format](0001-local-storage-format.md). It is independent
of importing Resilio Sync data. It requires no previous Rustle volume format.

1. Explicitly freeze legacy writes and invitations on the participating nodes. Resolve pending edits and confirm the source inventory, membership and revocations with the owner. Keep a recoverable copy.
2. Create a new root and share ID. Verify the new fingerprint independently of the old credentials. Re-enroll each approved device and issue new grants. Never carry over invitation secrets, permissions inferred from cached roles or old signatures as proof.
3. Rehash local files before reuse. Compare against the reviewed inventory and sign a new initial snapshot. Verify the new ACL, contents and checkpoints before switching. Persist migration progress so a crash resumes safely. Never run both protocols as writers of one working tree.
4. Retire the old registration without deleting local files. Before cutover, an explicit abort can resume the frozen share. After cutover, retain the new checkpoints and reconcile changes explicitly. Never resume legacy sync as automatic recovery.

For remaining legacy readers, an owner may export selected files one way to a separate legacy folder. Those copies have legacy confidentiality. Never import its writes or ACLs automatically.

An offline device can miss revocation. Peers can withhold updates. No checkpoint proves global freshness or prevents an authorized writer from republishing old content. Revocation cannot erase previously read data. This protocol trusts permitted readers with plaintext. A ciphertext-only role and content key rotation would need a separate design.

## Shared decision vectors and acceptance

Run the same enrollment vectors in Rust and Python. Start each case with a pending `advanced-pq` application.

| Decision received | Expected result |
| --- | --- |
| Matching denial with both valid signatures, including redelivery after reconnect | Persist `denied` once. Restore it offline after restart. Grant no access. |
| Matching approval with both valid signatures | Require the credential, ACL and checkpoint checks before granting access. |
| Unsigned legacy rejection, either signature missing or invalid, or a decision for another share, invitation or applicant | Keep the application pending and the secret intact. Never retry as `advanced`. A later valid decision for the live request can still complete it. |

Alice has one enrolled device. ACL `Q1` grants it write access under `g`. Alice signs `A → B` and an offline branch `A → X`. At `Q2` the owner demotes Alice, recording `B` as the cutoff for `g`. At `Q3` the owner grants Alice write access under `h`. Each row starts independently with the stated checkpoint and valid signatures unless specified.

| Known ACL and heads | Input | Expected decision |
| --- | --- | --- |
| `Q2, B` | Replay `Q1` or use `g` to backdate a child of `B` | Keep `Q2, B`. No write or deletion. |
| `Q2, B` | Fetch `A` to verify history | Accept ancestry only. Keep `B` current. |
| `Q1, X` | Receive `Q2` and proof of `B` | Enforce demotion. Preserve `X` for review. No automatic install. |
| `Q3, B` | Use `g` to publish a child of `B`, then use `h` to publish a valid child citing `Q3` | Reject the first. Admit the second. |
| `Q2, B` | Different owner-signed revision at epoch 2 | Pause on the fork. Never restore write access automatically. |

Before enabling this protocol, specify canonical bytes, domain labels, proof construction, provider requirements, resource limits and shared positive and negative cryptographic vectors. Require independent cryptographic review. Verify both TLS providers expose the negotiated group and a TLS 1.3 exporter. Keep the share offline if either check is unavailable.

Test all four Rust/Python pairings and both [storage handoff directions](../development.md#handoff-checklist). Cover stripped signatures, wrong roots, classically negotiated TLS, replay across connections and shares, racing applicants, denied retries, revocation mid-transfer, missing ancestors, interrupted migration and restored volumes. Verify the legacy path separately with supported Resilio versions in both directions. Record the exact builds, platform and results before claiming interoperability.
