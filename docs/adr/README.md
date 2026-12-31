# Architecture decision records (ADRs)

English | [简体中文](README.zh-CN.md)

This index lists all architecture decision records for Rustle Sync. Each ADR applies to both the Rust and Python implementations unless stated otherwise. ADRs marked **Draft** or **Proposed** describe planned designs and are not implemented yet unless a narrower baseline is noted in the document.

| ADR | Status | Summary |
| --- | --- | --- |
| [ADR 0001](0001-local-storage-format.md) | Draft (SQLite v1 baseline shipped) | Shared v1 local storage format across Python and Rust. Local encryption and key protection are planned; current volumes and backups may contain readable keys. |
| [ADR 0002](0002-hybrid-post-quantum-transport.md) | Proposed | Hybrid post-quantum key exchange (`TLS 1.3` with `X25519MLKEM768`) for sync connections and transport policy modes. |
| [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md) | Proposed | Encrypted `v5` shares with separate `writer`, `reader` and ciphertext-only `replica` keys, independent key derivation and composite post-quantum signatures. |
| [ADR 0004](0004-snapshot-replay-and-rollback-protection.md) | Proposed | Signed parent references and durable checkpoints to prevent replay and rollback of snapshots and deletions. |
| [ADR 0005](0005-post-quantum-advanced-sharing.md) | Proposed | Post-quantum advanced sharing (`advanced-pq`) with per-device signatures, revocable grants and explicit migration from existing advanced shares. |
| [ADR 0006](0006-web-ui-form-login.md) | Proposed | Default Web UI login form, optional HTTP Basic Auth prompt and continued support for existing management API clients. |
| [ADR 0007](0007-dht-peer-discovery.md) | Implemented | Opt-in per-folder BEP 5 DHT peer discovery, privacy tradeoffs and fallback-free verification. |
| [ADR 0008](0008-quic-direct-transport.md) | Proposed | Optional QUIC v1 direct peer transport over UDP alongside TCP and uTP. |
| [ADR 0009](0009-legacy-readonly-egress-for-pq-shares.md) | Proposed | Optional node-local, strictly one-way legacy read-only egress (`G/H`, `A/B`, `D/E/F`) for post-quantum shares, including in-place upgrade from an existing legacy read-write share while retaining compatibility for existing read-only subscribers. |
