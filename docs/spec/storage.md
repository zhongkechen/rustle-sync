# Rustle Sync disk format v1

This is the on-disk contract, not a description of either implementation's
runtime objects. [The shared SQLite schema](../../storage/schema.sql) is the
executable definition of the tables, indexes, constraints, and format header.
Both implementations use it to initialize a new volume. This document specifies
what the records mean and how to read and write them. Unversioned development
volumes are not supported and are not rewritten automatically.

## Open and initialize

- The database is `rustle-sync.sqlite3` at the root of the volume, with
  SQLite `application_id = 0x52534c53` (decimal 1381190739) and `user_version = 1`.
  Check both on open. Refuse an unrecognized database without replacing it.
- Create a database and its schema only for a new volume. Take the exclusive
  `daemon.lock` first and enable SQLite foreign keys. Only one daemon may own
  the volume at a time.
- Commit related records together. Keep private state readable only by the
  service account. Store large payloads on disk and verify them before serving.
- Strings are UTF-8 JSON strings unless marked as bytes. Booleans are JSON
  booleans, not integers. JSON object order and whitespace are not significant.
  A newer, incompatible interpretation requires a new format version. When
  updating a record, preserve extension fields you don't own.

## Persisted values

| Record | V1 representation |
| --- | --- |
| Device ID | `settings.peer_id`: a JSON string of 40 hex digits (20 bytes). Stable for the lifetime of the node; never regenerate it on an existing populated volume. |
| Folder | `folders.id` is an opaque local identifier stored as TEXT. `config` is a JSON object with matching `id`, share `key`, `name`, and `path` (absolute path or JSON null when disconnected). Treat the network share ID derived from the key as distinct. |
| File index | Each `files` row has a local folder ID, slash-joined relative **raw byte** `path`, signed bencoded `entry`, and optional bencoded `stamp` and `info`. The database path must match the signed wire path. A signed entry with state 2 is a tombstone; do not discard it because the file is absent. |
| Fingerprint | Bencoded list `[device, inode, size, mtime_ns, ctime_ns]`. The first three are nonnegative integers; both times are signed nanoseconds since Unix epoch. This is a local change detector, not file identity or signed metadata. |
| Partial download | `partial_files` contains the signed entry, its bencoded piece metadata and optional fingerprint of the predecessor file. Verified payloads live at `pieces/<folder-id>/<lowercase-hex-signature>/<decimal-piece-index>`; incomplete prefixes use `<decimal-piece-index>.partial`. Piece indices start at zero and have no leading zeros. Verify against the signed version's piece digests before using payloads. |
| Archive | `archives` refers to raw-byte paths beneath the share's `.sync/Archive/`. `archived_at` is Unix epoch nanoseconds; `mode` contains permission bits; `stamp` describes the stored file using the fingerprint above. `hash` is the share's digest of the concatenated archived piece digests. |
| Advanced share | `advanced_shares.data` is a bencoded dictionary. `identity` has display-name bytes and `access`, `authority` and `file` private keys in PKCS#8 PEM. Enrolled shares store certificate DER in `root` and `access`, and an `acl` dictionary with its signed `entries` and aggregate `hash`. Owner records preserve `invites` and `members`; pending and denied members preserve their enrollment status. Do not infer permission from missing fields or replace the identity during a handoff. |
| One-time job | `transfer_jobs.id` equals the JSON object's `id`. Required fields are `id`, `master`, `job_type`, `state`, `name`, `key`, `dest_path`, `staging_path`, and `created_at`. Additional v1 fields: `ttl`, `expiration`, `finish_time`, `total_size`, `total_files`, `tree_hash`, `sources`, `delivered_files`, `hosts`, `usehosts`, `searchlan`, `searchdht`, `usetracker`, `relay`, `link`, `error`. Job timestamps and TTL are seconds. Byte counters are bytes. `sources`, `delivered_files`, and `hosts` are arrays. Runtime struct names, Rust enum representation, and Python tuples are not persisted contracts. |

Folder option keys are `hosts`, `usehosts`, `deletetotrash`, `override`,
`paused`, `searchlan`, `searchdht`, `usetracker`, `relay`, `selective`,
`selected`, `excluded`, `transferpriority`, `service`,
`legacy_placeholders` and `placeholders`. Hosts and selections are arrays
of UTF-8 strings; priority is an integer from 0 to 4; the remaining options
are booleans. Missing arrays default to empty; priority defaults to zero;
`usehosts` and `deletetotrash` default to true, and the remaining flags to false.

This spec defines the supported disk contract. It does not say that the
draft Rust backend handles every feature yet; unported records must fail
closed. See the [rollout and verification checklist](../shared-state.md).
