# Rustle Sync disk format v1

This is the on-disk contract, not a description of either implementation's
runtime objects. [The shared SQLite schema](storage-v1.sql) is the
executable definition of the tables, indexes, constraints, and format header.
Both daemons use this format exclusively and run the SQL to initialize a new volume. This document specifies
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
| Folder | `folders.id` is an opaque local identifier stored as TEXT (see the namespace below). `config` is a JSON object with matching `id`, share `key`, `name`, and `path` (absolute path or JSON null when disconnected). Treat the network share ID derived from the key as distinct. |
| File index | Each `files` row has a local folder ID, slash-joined relative **raw byte** `path`, signed bencoded `entry`, and optional bencoded `stamp` and `info`. The database path must match the signed wire path. A signed entry with state 2 is a tombstone; do not discard it because the file is absent. |
| Fingerprint | Bencoded list `[device, inode, size, mtime_ns, ctime_ns]`. The first three are nonnegative integers; both times are signed nanoseconds since Unix epoch. This is a local change detector, not file identity or signed metadata. Directories use `[device, inode, mode]`; symlinks use `[device, inode, target_bytes]`; xattrs may use `[b"xattr", device, inode, SHA-1(value)]`. A missing fingerprint does not invalidate the signed entry. |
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

See the [rollout and verification checklist](../shared-state.md). Readers
must reject unsupported or invalid persisted records without overwriting them.

## Selective-sync placeholders

A managed `.rsls` placeholder is the following three ASCII lines, each
terminated by a single LF:

```text
Rustle Sync placeholder v1
The file is not on this device. Use Download in the Rustle Sync Web UI.
<64 lowercase hexadecimal tag characters>
```

The tag is
SHA-256 over the raw 20-byte device ID, a literal ASCII colon, and the
UTF-8 local registration ID, in that order. It binds cleanup to the
registration and persists across daemon changes. Readers may also remove an
unchanged marker for the older Rust tag (the same formula using the lowercase
hexadecimal network share ID in place of the local ID). Do not overwrite
existing files or remove foreign, changed, or `.rustlelink` files.

## Discovery state

`settings.dht_node_id` is a 40-digit hexadecimal JSON string, separate from
the peer ID. `discovery.dht_routing` and `discovery.tracker_cache` are
optional rebuildable caches. The routing object maps socket-address strings
to 20-byte JSON arrays, and the tracker cache contains `source` and
`conf` (a fetched configuration object). An implementation may ignore a
cache it cannot use, but must preserve the DHT ID on handoff.

## Diagnostic history

`diagnostic_events` and `diagnostic_alerts` store the bounded management
history. Event IDs increase across daemon switches, UTC times are whole Unix
seconds, and boolean columns use 0 or 1. A folder reference is the opaque
local registration ID, never the protocol share ID. Historical events may
refer to a removed folder. Counters and sampling buffers are in memory;
request bodies, credentials and share keys do not belong in the journal.
The tables are additive: initialize them from the same SQL on a v1 volume
that was created before diagnostics became shared.

## Service records and ciphertext replicas

### Local registration namespace

A folder ID is opaque: use it as text, not as a number. It is also a single
path component, so the allowed grammar is `[A-Za-z0-9_-]{1,128}`.
`__master__` is reserved for the device-link registration; `__job_<id>` is
reserved for a transfer job's service registration. IDs in those namespaces
are never assigned to ordinary folders.

### Advanced shares

An advanced record is attached to a folder by its local ID; the folder's
`key` is the empty string. Its bencoded `identity` is required and has
`name` as UTF-8 bytes and PKCS#8 PEM byte strings `access`, `authority`,
and `file`. `owner` is the bencoded integer 0 or 1. An enrolled record
has `root` and `access` certificate DER and `acl` as a dictionary of
`entries` and `hash`. Entries retain their original signed encoding in
canonical ACL entry-ID order; `hash` is the SHA-1 of the concatenated
per-entry hashes. Verify the chain and signed ACL; never infer authorization
from a cached role or reconstruct signatures with a locally generated key.

- An owner has `invites`, keyed by SHA-1 of the raw invitation secret, and
  `members`, keyed by Keccak-256 of the bencoded public-key dictionary.
  Member records have a name, `public_keys` for the same three key slots,
  and may have `tunnel_revocation` (0 or 1), `access_cert` (DER), or
  `denied` (1). An owner member without a certificate or denial is pending.
- An unenrolled member keeps the invitation `share` and `invite` bytes.
  A consumed or denied invitation has empty `invite`; `denied = 1`
  is terminal. An enrolled member can have `revoked = 1`. Preserve
  both terminal decisions and owner-side membership records on restart.
- Persist the folder metadata and first advanced record in one transaction.
  Commit an ACL change with its corresponding enrollment/member update;
  a stale metadata write must not roll the ACL or revocation back.

### Device linking

The `__master__` folder row has `service: true`, an M key, and a path to the
device-link directory under the data volume. The mount is addressed by its
stored path, not reconstructed from a new timestamp on daemon restart.
The folder uses the same signed SQLite index as other folders. Its
`identity.dat`, `devices/<Base32 device-id>/info.dat` and
`devices/<Base32 device-id>/folders/<lowercase-hex-share-id>.dat` records use
the bencoded device-link protocol structures, not runtime object dumps.
Preserve identity bytes, device information, advertisements, and
advertisements marked as deleted. Unlinking removes the authoritative
registration and its index; do not resurrect it from a leftover directory.

### One-time transfers

The on-disk job type numbers are 0 master transfer, 1 continuous master,
2 slave transfer, 3 script only, 4 send shared files and 5 receive shared
files. The implemented one-time file jobs use 4 or 5. State numbers are
0 invalid, 1 awaiting commit, 3 working, 7 seeding, 10 finished, 11 expired,
and 12 error. 13 is the API state-version marker, not a persisted job state.
Do not treat unknown types or states as one of the supported states.

A source object contains `src_path` (absolute), `tree_path` (relative),
`is_dir` (boolean), `size` in bytes and `files`, an array of snapshots.
Each snapshot has absolute `path`, relative slash-delimited `tree_path`,
`size`, `mtime_ns` and optional `ino`. Before serving a staged source,
compare the persisted snapshot to the source. Each delivered record contains
`tree_path`, absolute `dest_path` and `size` in bytes. Persist the final
conflict-resolved destination; a completed job must not deliver a second copy
when reopened. `tree_hash`, when present, is an unpadded Base32 manifest hash.
The on-disk job ID is an opaque ASCII token using the folder-ID grammar, limited to 120 bytes to leave room for the service prefix. The volume owns the job's staging data below `.TransferJobs/<job-id>/`:
`staging` for a sender and `recv` for a receiver. The job's
`staging_path` points to the active directory. Its service registration
uses the same ID for index and piece references throughout a handoff.

### Ciphertext-only F replicas

An F key uses a regular folder row (`service: false`), with no plaintext
decryption key in the record. The SQLite file index retains the signed
encrypted manifest and encrypted path bytes. The backing files are stored
under their wire ciphertext names; the daemon must not recreate a missing
version by scanning them as plaintext. A D or E key can restore bytes from
the F index and payload; an F key alone cannot decrypt them. A stopped F
replica can be reopened by the other implementation without copying or
renaming existing payloads.
