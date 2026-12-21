# ADR 0002 — Hybrid post-quantum key exchange for sync connections

English | [简体中文](0002-hybrid-post-quantum-transport.zh-CN.md)

**Proposed · 2026-12-12** · Applies to Rust and Python. The extension and settings below are unimplemented.

## Decision

Use **TLS 1.3 with X25519MLKEM768** for upgraded peer connections. Keep the existing way each share authenticates its peers. Enable the change explicitly and keep the current protocol as the default during rollout. Upgrading a connection requires no new share key, link, device pairing or disk migration.

The immediate threat is a passive observer recording sync traffic today and recovering its contents later with a quantum computer. The hybrid group combines ephemeral X25519 with ML-KEM-768. The aim is to keep recorded TLS application data confidential if either component remains secure. Use a maintained TLS implementation for the combination, key confirmation, directional traffic keys, authenticated records and key updates. See [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) and [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4).

## Where the change fits

| Connection | Current path | Proposed upgrade |
| --- | --- | --- |
| A/B, G/H, D/E/F, M and one-time jobs | `RESSN\0`, Secure Remote Password (SRP) proofs, AES-128 stream, tunnel greetings, multiplexed channels | Keep SRP. Switch to hybrid TLS immediately after the proofs, before `tunnel_connect`. |
| Advanced invitation | SRP with the invitation secret, then `get_access` in the tunnel | Use the same upgrade with a separate key derivation label. Keep approval and root pinning. |
| Enrolled advanced member | Length-prefixed 44-byte share dictionary, mutual TLS over direct TCP, tunnel greetings | Negotiate the hybrid group within the existing TLS handshake. Keep certificate, identity, ACL and revocation checks. |

The boundaries are in [Rust wire](../../rust/src/wire.rs) and [Python protocol](../../python/rustle_sync/protocol.py), with separate [Rust](../../rust/src/daemon/advanced.rs) and [Python](../../python/rustle_sync/advanced.py) paths for advanced shares. Keep transport credentials distinct from [file keys](../../rust/src/crypto.rs). In particular, preserve the ciphertext manifest tunnel's `type=4` behavior. An F replica still receives only ciphertext. Neither an authenticated connection nor a peer ID grants write access.

## Compatibility policy

The modes below configure the existing SRP and mutual TLS paths. New
share protocols set a minimum independently of this setting.

Use one policy per process. Both daemons would read `pq_transport` from startup JSON. Expose the same values through `--pq-transport` on `serve` and `cli` and through the Python client. Reject conflicting settings, unknown values and opt-in modes the local provider cannot enforce before opening connections. Apply the policy in both directions, including enrollment, retries and alternate sources. Keep existing invocations and API responses valid. This transport policy leaves [local storage v1 in ADR 0001](0001-local-storage-format.md) unchanged and never uses the volume unlock key.

| Mode | SRP path | Enrolled advanced path |
| --- | --- | --- |
| `legacy` (default) | Send no extension, ignore optional offers and use the existing stream. | Keep today's TLS settings, including provider defaults. |
| `prefer` | Offer or accept the upgrade. A valid exchange without mutual opt-in continues on the existing stream. | Prefer the hybrid group while allowing existing TLS parameters in the same negotiation. |
| `required` | Require mutual opt-in and successful hybrid TLS. Reject a missing offer or selection. | Require TLS 1.3 and the hybrid group. Reject any other result. |

Two SRP peers using `prefer` or `required` upgrade. An old initiator can connect to a `prefer` responder unchanged. In the reverse direction, an old responder that ignores the offer can continue normally. Some implementations may reject unfamiliar fields. Keep those deployments on `legacy` until tested. Either side setting `required` excludes peers unable to negotiate hybrid protection.

**For the existing protocols, only `required` enforces a security floor.** An active attacker can strip an initial SRP offer before either side selects the extension. In `prefer` this can produce a legacy connection, even after a previous hybrid connection. Report the actual result per connection. Discovery, version strings and self-reported peer IDs cannot establish a durable security policy. A mixed share can still send the same file over a weaker connection elsewhere.

### Minimum transport for new shares

| Process mode | [v5](0003-encrypted-shares-and-ciphertext-replicas.md) writer, reader and replica | [advanced-pq](0005-post-quantum-advanced-sharing.md) enrollment and members |
| --- | --- | --- |
| `legacy`, `prefer` or `required` | Always require hybrid TLS and v5 membership authentication. | Always require hybrid TLS and the ADR 0005 identity proofs over direct TCP. |

For every connection in this table require TLS 1.3 and verify the actual
X25519MLKEM768 group. Disable early data and resumption. Select the protocol
from the registration and a distinct, bounded opening. Reject mismatches.
Never try the SRP upgrade below, another share protocol or a weaker route.
Apply the same rule on reconnect and when switching sources.

If a build lacks a required capability for a new share, report it and keep
that share offline. Other shares retain their configured policy. This does
not relax startup validation for an explicitly unsupported process mode.
Local offline recovery does not require a TLS provider.

Test all three defaults in both directions using the shipped Rust and
Python images. Record the binding and provider versions, negotiated group,
route and outcome. Include a mixed node where only the existing protocol
can connect. A standalone library probe cannot establish daemon support.

## SRP upgrade on the wire

1. Keep the greeting and the four existing length-prefixed bencoded dictionaries. An enabled initiator adds `rs_pq` with integer value `1` to the opening alongside `share` and `nonce`. An enabled responder selects it by echoing `rs_pq=1` in the salt/public-value offer. Never select it unsolicited. Enabled parsers reject duplicate keys, wrong types, unsupported values and misplaced selections. Bound each dictionary to 4096 bytes before allocation in both directions.
2. Verify the existing SRP proofs. After selection, the next bytes following the responder proof are a TLS ClientHello from the initiator. Do not start the legacy cipher, send a tunnel greeting or open a channel first.
3. Authenticate TLS with a single-use external pre-shared key (PSK) derived from this SRP session. Both parties compute the following using [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-384. Strings are ASCII without terminators. `||` denotes concatenation.

   ```text
   T       = greeting || opening || offer || initiator_proof || responder_proof
   purpose = "share" or "invite"
   PRK     = HKDF-Extract(48 zero bytes, 40-byte SRP session secret)
   PSK     = HKDF-Expand(PRK, "rustle-sync/pq1/tls13/" || purpose || SHA384(T), 48)
   ```

   Hash the exact bytes sent or received, including each four-byte network-order length. This binds roles by message order, share ID, nonces, type, selection and proofs. Determine the purpose from the local credential lookup. Use `invite` only for advanced enrollment. Never use the share key, invitation secret or a file key directly as the TLS PSK.
4. Use PSK identity `rustle-sync/pq1`, scoped to this connection, TLS 1.3 external binder, `psk_dhe_ke`, `X25519MLKEM768` (group `0x11ec`) and `TLS_AES_256_GCM_SHA384`. Require actual PSK selection and the exact group and suite. Disallow PSK-only exchange, certificate fallback, tickets, resumption and early data. Erase temporary secrets promptly. See [RFC 9257 §6](https://www.rfc-editor.org/rfc/rfc9257.html#section-6).
5. Complete and verify the TLS handshake before consuming application data. Exchange the existing `tunnel_connect` and `tunnel_accept` inside TLS, check peer IDs, then continue with unchanged multiplexing, compression, manifests and pieces. TLS remains end-to-end across a relay.

For enrolled members, omit this PSK construction entirely. Keep mutual TLS, verify the negotiated version and group before tunnel traffic, and use fresh handshakes without early data or resumption in the enabled modes. A handshake failure cannot authorize a member or establish revocation.

Once selected, **any failure closes the connection**. A timeout, reset, invalid proof, binder mismatch, TLS alert or failed record authentication must never trigger a legacy retry. Apply the same policy on TCP, uTP, relay and relay-to-direct upgrades. Keep advanced connections on direct TCP.

## Consequences and alternatives

- The SRP exchange and routing identifiers remain visible. Discovery, Hub services, management HTTPS, stored ciphertext, hashes and Ed25519 signatures are unchanged. A future active quantum attacker could still target authentication or forge signatures. [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) proposes hybrid signatures and ciphertext-only replicas for a new share format. [ADR 0005](0005-post-quantum-advanced-sharing.md#migration-and-limits) covers explicit migration of advanced shares.
- Requiring hybrid TLS for everyone immediately would disconnect existing peers. Upgrading only mutual TLS would leave key-based shares and invitations unchanged. Adding a raw KEM output to the legacy stream cipher would require designing and reviewing a new record protocol.
- SRP gains a TLS handshake. The hybrid key shares alone take 1216 client bytes and 1120 server bytes. Handle fragmentation below the tunnel, retain timeouts and cancellation, and bound pending handshakes and buffers. Rust's current TLS stream wraps TCP. Both implementations need a TLS adapter over the existing byte streams, including uTP and relay, with the original transport still visible to scheduling and diagnostics.

## Evidence and remaining work

On Linux at Rustle Sync `0f055ae`, the Python responder did not echo `rs_pq=1` when it was added to the opening over local pipes. It completed SRP and exchanged legacy frames in both directions for A/B, D/E, D/F, G/H, M and invitation credentials. Separately, OpenSSL 3.5.10 completed an in-memory hybrid handshake with a random external PSK and rejected a mismatched PSK and an X25519-only server. These checks leave the proposed binding, Rust and third-party interoperability unverified.

### Implementation checkpoint (not enabled)

Both implementations now share test vectors for exact wire-byte transcript hashing
and purpose-separated PSK derivation. Python bounds the initiating side's SRP
offer and proof to 4096 bytes before reading their bodies, matching its responder
and Rust. The disconnected selection validator in both implementations uses
46 shared raw-wire cases to reject invalid or duplicate dictionaries,
wrong-type or misplaced `rs_pq` fields, unsolicited selection and missing
selection in `required`. A valid unselected `prefer` exchange remains legacy;
mutual opt-in only selects the intended next handshake, not an authenticated
TLS connection. Numeric tokens must use valid bencode syntax, while the
transcript preserves the original dictionary order. This does not send or
select `rs_pq` on a live connection or change the default legacy parser.

The [optional provider probe](../../e2e/tools/probe_pq_tls.c) uses OpenSSL 3.5 or
later to check the required external PSK, TLS version, group and cipher over a
fragmented in-memory byte stream. It rejects missing and mismatched PSKs and an
X25519-only server. With disposable mutually trusted certificates, the same
probe negotiates the hybrid group when both sides prefer or require it, and
negotiates X25519 within one handshake when one side is classical-only and
the hybrid-capable side also allows classical negotiation. A hybrid-only endpoint rejects a
classical-only endpoint in either role. Untrusted client or server certificates
and a missing client certificate fail mutual TLS. The probe checks the provider's
actual group, peer certificates, verification result, absence of session reuse
and early data before exchanging application bytes. These checks demonstrate
provider behavior with synthetic PSKs and certificates, not SRP integration,
advanced membership authorization or protection of daemon traffic. The Python standard
`ssl` interface does not expose the required TLS 1.3 session callbacks and
negotiated-group check; the Rust OpenSSL binding in use does not expose the
required external-PSK session callbacks. An audited provider adapter and shipped
runtime support remain required, as do connection-mode configuration,
fail-closed negotiation, advanced mutual TLS and route-level compatibility tests.

### Rollout and acceptance

1. Review the SRP-to-TLS binding independently. Prove that both language bindings and shipped images can select and inspect the group, enforce the external PSK mode and handle fragmented reads. Keep the feature experimental until both implementations pass.
2. Share positive and negative vectors. For a derivation-only check, use synthetic SRP secret bytes `00..27` and transcript digest bytes `00..2f` (inclusive hex ranges). Expected 48-byte outputs are below. Also test real handshakes with stripped, malformed and replayed offers, altered transcripts, wrong proofs, missing PSKs, classical-only groups, truncated records and invalid tags. Assert that failed upgrades release no application data and never retry in legacy mode.

   ```text
   share   306b849b0af4dcb6e13a665c5feeaedc608631b74d72a03feef76de3e6cbca75d41ff270670cd5a1fa1a35c4626f3d8e
   invite  a9f74ee2946c41b306994f12d1af65c91ed200cdd75be9dffa0157907be09334e41fb8328f77e6c909538f17d8af8230
   ```

3. Extend [E2E coverage](../../e2e/run.py) across all four Rust/Python pairings, both roles, every mode pairing and each supported path in isolation. Verify the selected group and route, read-only and F restrictions, enrollment, revocation, compressed transfers and verified piece reuse after a source change. Compare handshake bytes, latency and peak memory. Test supported Resilio clients in both directions. Include earlier stable peers once available. Record versions, platform, share type and results before claiming compatibility.
4. Upgrade both ends in `legacy`. Trial `prefer` on tested deployments. Record mode, negotiated protection, route and sanitized failure category without keys, transcripts or links. Require hybrid protection only after checking every source and enrollment path. Repeat Rust → Python → Rust and the reverse with the same stopped volume and startup policy.
5. To revert the transport setting on existing protocols, stop the node and explicitly restore `legacy`. The minimum for new shares remains in force. Switch binaries only if the previous build supports the volume format and its protection settings. No reindex or key rotation is needed. Older binaries may ignore new settings. Where `required` is mandatory, block such a rollback and keep the node offline.
