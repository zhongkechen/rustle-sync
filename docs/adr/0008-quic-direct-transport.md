# ADR 0008 — QUIC direct peer transport

English | [简体中文](0008-quic-direct-transport.zh-CN.md)

**Proposed · 2026-12-21** · Applies to Rust and Python. QUIC is not implemented.

## Decision

Add QUIC v1 over UDP as an optional **direct peer transport**, alongside TCP and uTP. Use [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) and its [TLS 1.3 integration](https://www.rfc-editor.org/rfc/rfc9001.html), not HTTP/3 or a new reliable-UDP protocol. QUIC supplies reliability, congestion control, loss recovery, encryption and flow control; Rustle continues to own peer discovery, share authentication, permissions, file versions, piece verification and resume.

QUIC can improve connection setup and behavior on lossy or changing networks. It also adds a UDP dependency, a library and operational complexity. In particular, QUIC does not guarantee NAT traversal, and wrapping the existing multiplexed tunnel in one stream does not by itself remove head-of-line blocking between its logical channels. Measure these trade-offs rather than promising a speedup.

## Scope and compatibility

- Implement the same negotiated wire format and observable behavior in both language backends. QUIC is a Rustle extension, not a Resilio or Syncthing compatibility claim.
- First deliver direct A/B standard shares; extend the same audited key-based path to D/E/F, G/H, M and one-time transfers only after their individual acceptance tests pass. Keep unsupported share families on their current allowed transports; QUIC-only configurations must fail clearly for them.
- Advanced invitations and enrolled members retain their existing direct TCP paths until a separate authenticated QUIC binding is specified and verified. [ADR 0002](0002-hybrid-post-quantum-transport.md), [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) and [ADR 0005](0005-post-quantum-advanced-sharing.md) remain authoritative: no new route may bypass a required hybrid group, signature, membership, ACL, revocation or share-protocol restriction. QUIC phase one does not support v5 or advanced-pq.
- Keep the [v1 disk contract](0001-local-storage-format.md), share keys, device IDs, wire file records and existing transfer semantics. Do not migrate keys, create a new device ID, change existing registrations or discard verified pieces when changing transport.

## Configuration and endpoint selection

| Setting | Proposed behavior |
| --- | --- |
| `tunnel_protocols` | Add the optional value `quic`. Omission preserves the existing TCP/uTP/Relay defaults. Explicit `["quic"]` allows only QUIC; never silently add another transport. |
| `quic_port` | Dedicated UDP listener on the configured peer interface; omitted or `0` selects a free port, 1–65535 requests that exact port. Reject invalid values or explicit collisions. Do not bind when QUIC is disabled. |
| `quic_port` in `GET /api/v2/client/settings` | Report the actual bound port or 0 if inactive. Keep `listeningport`, `udp_port` (uTP), and `dht_port` unchanged. |
| Known peers | Extend known-address configuration/API to carry an explicit QUIC transport and UDP port. Preserve untyped legacy entries and their current semantics. Specify the versioned persistence/validation extension consistently with ADR 0001 before enabling it. |

Keep QUIC on a separate UDP socket from uTP, LAN multicast and DHT. Never infer a QUIC endpoint from a TCP/uTP port or legacy peer ID. Support IPv4 and IPv6, explicit bind addresses, and fixed ports for firewalls; NAT mapping is optional and must be verified before advertising a public endpoint. Do not claim a UDP endpoint is reachable merely because discovery returned it.

Phase one uses explicitly configured QUIC endpoints. Add capability-tagged discovery subsequently for LAN and a Rustle Hub Tracker. A QUIC advertisement carries the existing share identifier, peer identifier, QUIC protocol version and actual UDP endpoint, and is only an untrusted candidate. Use a separately versioned Rustle discovery extension; preserve the legacy messages and their meaning. Do not add unsupported data to vendor Tracker or relay traffic. Define exact encoding and bounds in shared wire vectors before enabling automatic discovery. [ADR 0007](0007-dht-peer-discovery.md) BEP 5 entries have no transport tag: do not reinterpret or overwrite conventional endpoints. QUIC DHT discovery needs an explicit, separately specified Rustle extension; until then use known addresses or verified LAN/Hub advertisements.

When an explicitly advertised/configured QUIC endpoint is eligible, try it before opening a new allowed direct TCP/uTP session. Retain the existing ordering among legacy routes. Do not replace a healthy direct session just because QUIC appeared; on failure or reconnect, select another allowed authenticated route. A bounded QUIC timeout or an unsupported transport may fall back to TCP/uTP/Relay only if allowed by configuration and security policy. Invalid authentication, malformed negotiation, or a selected security requirement failing must close the attempt and must not cause a weaker security retry. Avoid duplicate file streams by applying the existing per-peer/share connection budget and session arbitration to all transports. Relay remains separate; no QUIC-through-relay in this ADR.

## Authentication and wire boundary

QUIC uses TLS 1.3 with the distinct ALPN `rustle-sync-quic/1` (ASCII). Disable 0-RTT, early application data, session resumption and active migration initially. Use a maintained QUIC/TLS implementation, not custom packet crypto. A transport certificate or a completed QUIC handshake alone does **not** prove membership of a key-based share.

For the initial A/B profile, use a client-initiated reliable bidirectional stream, one existing share tunnel per QUIC connection. Start the existing bounded SRP exchange on that stream only after TLS handshake confirmation. Retain the share-specific SRP credential and all proof checks. Bind mutual authentication to the same TLS connection using a TLS 1.3 exporter ([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html)); both parties prove possession of the SRP session secret in role-specific confirmations over the exporter, exact length-framed SRP transcript and protocol/version context. Use domain-separated HKDF/HMAC with SHA-384. Distinct directions, a fresh session and constant-time proof verification are intended to prevent replay, reflection and a TLS-terminating intermediary forwarding a valid exchange between connections. Specify exact framing, labels and independent cross-language test vectors in a wire specification, and independently review this binding before enabling the transport. A provider without a supported exporter API must refuse QUIC.

The transport TLS certificate for key-based shares is not a replacement for SRP and must not be treated as a globally trusted identity. Only the bound mutual proof admits the share; do not release sync greetings, metadata, manifests, file contents or job operations before both sides complete authentication. Keep existing peer-ID verification, share roles, signed file records and read/write/ciphertext-only restrictions. No key material, invitation or full transcript in logs. Do not nest a legacy TLS 1.2 record channel or legacy AES stream cipher in the QUIC byte stream after this new authenticated boundary.

After admission, adapt the QUIC stream to the existing tunnel framing and logical multiplexing. The wire payload and storage semantics stay the same. Reserve native QUIC multi-stream mapping for a separate protocol extension after proving independent-stream authorization, ordering, fairness and cancellation; do not silently change logical channel semantics. An unexpected stream, excess streams or unauthenticated application bytes are protocol errors. On FIN/reset/connection loss, cancel pending operations, release buffers and reuse verified pieces on the next allowed connection.

The first QUIC profile may use classical TLS 1.3 only for share/policy combinations that permit classical transport. If `pq_transport=prefer` is enabled, use QUIC only once the provider and binding preserve that policy; if `pq_transport=required`, QUIC is ineligible unless the implementation verifies the exact required X25519MLKEM768 group and satisfies the authenticated binding. A failed required route never falls back to a classical route. Do not relax the existing SRP/TLS requirements in ADR 0002.

## Resource and diagnostics requirements

Bound pending handshakes, connections, streams, idle time, per-stream and per-connection receive windows, queued sends, retransmission work and memory. Use QUIC address validation/anti-amplification and provider congestion control; do not bypass the existing upload/download limits or pause acknowledgment and durable commit behavior. Share the existing connection limit across routes. Explicitly close on daemon shutdown and release tasks and sockets. Active migration and multipath are out of scope; a change of address can reconnect without dropping verified pieces.

Expose `transport: "quic"` and actual endpoint in peer status and logs only after authentication. Distinguish discovery candidates from online peers. Record sanitized handshake result, negotiated QUIC and TLS versions, security mode, route, transfer progress, and fallback reason. A QUIC discovery candidate or management HTTP connection is not a successful QUIC sync.

## Rollout and acceptance

1. Select maintained Rust and Python QUIC implementations supporting TLS 1.3, ALPN, exporters, cancellation, bounded streams and flow control. Prove that packaged providers expose and enforce required settings; do not silently select another provider or disable authentication. Review the wire proposal and publish common vectors for frame limits and the channel binding.
2. Add tests to the existing shared [E2E suite](../../e2e/run.py), not a second runner. Verify Python→Python, Python→Rust, Rust→Python, Rust→Rust in both peer roles; QUIC-only with LAN/Tracker/DHT/Relay and TCP/uTP disabled as applicable, explicit addresses and an actual authenticated QUIC roster entry. Assert exact bytes, authenticated metadata, read-only refusal, pause/resume, restart, interrupted partial reuse, archive/deletion and source switching. Test IPv4 and IPv6, large files and multiple peers.
3. Test wrong share keys/proofs, wrong ALPN, altered transcript, replayed or reflected confirmation, cross-connection proof relay, invalid lengths, early data, stream flood, reset, loss/reordering, unreachable UDP, port collision and fallback. Assert that failed authentication installs no files and never retries with weaker security. Test admission limits, memory and backpressure with slow peers. Add separate tests for each future discovery route with all other paths disabled.
4. Run unchanged TCP/uTP/Relay compatibility matrices and real Resilio compatibility against the current baseline. Existing clients must not see new QUIC advertisements or a changed key/registration unless explicitly supported. Verify `quic` alone never passes via fallback. Record provider versions, actual transport, security parameters, bytes, setup latency, throughput, CPU and peak memory. Prove stopped-volume handoff with no reindex or redownload.
5. Keep experimental and off by default until both implementations and all advertised feature combinations pass. Roll back by removing `quic` and restoring an explicitly allowed legacy route, without changing the volume or key. Security floors and required features remain enforced.

## Alternatives

Improving TCP/uTP alone avoids another UDP stack but does not provide QUIC's standardized encrypted transport and streams. HTTP/3 adds request/response semantics that the existing bidirectional protocol does not need. A new multipath or native-stream protocol would be a much larger compatibility change. Introduce the optional byte-stream adapter first and expand only after verified benefits.

No implementation, compatibility, performance or security test results are asserted by this ADR.
