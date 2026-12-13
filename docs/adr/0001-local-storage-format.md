# ADR 0001 — Share one local storage format across Python and Rust

English | [简体中文](0001-local-storage-format.zh-CN.md)

**Status** Draft · **Format** v1 · **Current implementation** [#7](https://github.com/zhongkechen/rustle-sync/pull/7)

The shared SQLite layout exists in both daemons. **Local encryption and key
protection below are proposed requirements for v1.** Current builds can
store share keys and private keys in recoverable form. Treat the volume and
its backups as credentials. No stable release has frozen v1.

## Context

The Python and Rust daemons can act as the same node at different times.
Synchronizing the files alone cannot recover its identity, approvals, signed
deletions or partially received versions. Rebuilding those records from a
directory scan could publish an unintended change or lose an access decision.

## Decision

Both daemons use one versioned format under `--storage`. Stop the current
daemon before starting the other with the same volume and mounted share
paths. For a protected volume, give both daemons access to the same local
unlock credential. Both implementations read and write v1 directly without
invoking the other runtime, exporting state, copying payloads or rejoining
shares.

The [shared SQLite schema](../../resources/sql/storage-v1.sql) defines the tables,
indexes, constraints and header. This ADR defines the meaning and encoding
of the records and their associated files. SQLite transactions keep related
metadata together. Large payloads stay on the filesystem so a handoff can
reuse them in place. Persist explicit fields independently of Python classes,
tuples, Rust structs and enum layouts. The field encodings and paths below
describe the logical view after unlocking. The SQL script alone provides
no encryption.

### Alternatives

Keeping separate formats would require a converter in each direction.
Every switch would have to translate signed history, credentials and
incomplete transfers without loss. A shared database avoids that conversion
but requires coordinated format changes. Keeping all payloads in SQLite
would also put large transfers and archives on the metadata write path.
With separate files, writers must order payload and metadata updates carefully.

## Local protection in v1

Protect a stopped volume, daemon-managed files and backups against offline
disclosure and undetected modification. A running, unlocked daemon can
access its own state. The protection does not hide sizes or timing, prevent
rollback of a complete valid backup or encrypt the user's working tree and
restored output. Use filesystem protection for those plaintext locations.
[Transport](0002-hybrid-post-quantum-transport.md) and
[encrypted shares](0003-encrypted-shares-and-ciphertext-replicas.md)
have separate keys and lifetimes.

### Unlock and recovery

- Generate a random 256-bit volume key for each new volume. Keep only an
  authenticated, wrapped copy in a small `volume.key` header next to the
  database. Bind the format, random volume ID, algorithm suite and key slot
  to the wrapping operation. Bound all fields before processing the header.
  Never store the unwrapping key in the volume, its backups or a share.
- Obtain that key from the OS credential store or a separately provisioned
  secret for unattended services. Use a protected descriptor or secret
  mount outside the volume. Exclude raw keys from arguments, logs, ordinary
  configuration and diagnostics. Both daemons must support the same portable
  unlock path. Derive independent database and file keys from the volume
  key with [HKDF-SHA-384](https://www.rfc-editor.org/rfc/rfc5869.html),
  the volume ID as salt and distinct purpose labels.
- Allow a second slot for an independently held offline recovery key.
  Back up the header with the encrypted state and test recovery on a clean
  host. Losing all unlock credentials makes private state unrecoverable.
  To rotate an unlock key, verify and durably replace the wrapped header
  before retiring the old slot. Old backups retain their old credentials.
  If the volume key leaks, re-encrypt under a fresh key and rotate any
  credentials the leak may have exposed.

#### Tested components, not daemon support

Python and Rust share the envelope and [synthetic fixture](../../resources/vectors/volume-key-v1.json).
Their component tests also exchange an authenticated SQLCipher 4 database and
AES-GCM protected objects. The database profile uses a raw 32-byte database key,
SQLCipher compatibility 4 (4096-byte pages, authenticated pages and encrypted
journal data), and in-memory SQLite scratch space. Rust enables the development
profile with `--features protected-db`; Python uses the `protected-db` extra.
Neither option enables protected volumes in the daemon.

The protected-object codec uses an 81-byte header: 8-byte magic `RSLSOF\x00\x01`,
one-byte purpose (1 partial, 2 archive, 3 linked device, 4 transfer), 32-byte opaque
object ID, 32-byte random generation and unsigned 64-bit big-endian extent. The
key is derived from the volume's file key, volume ID and label suffix
`immutable-object/` followed by the header. The header is followed by a 16-byte
empty-plaintext tag at index 0, then independently authenticated 1 MiB chunks
(the last can be shorter). The 96-bit big-endian index is the nonce. Associated
data is the volume ID, header and nonce in order. Reject unexpected generation,
purpose, extent and trailing data. The prototype limits one immutable object to
64 GiB; larger payloads will need multiple independent objects when integrated.

The offline rotation components take the same exclusive daemon lock and verify
the replacement envelope before an fsynced rename. Rotation keeps the same
underlying volume key. A private regular, singly linked 32-byte file outside the
volume is a portable credential source. The daemon still refuses all protection
headers: protected archives, resume, device links, transfer staging, portable F
recovery and real encrypted-daemon handoff are not yet connected or verified.

The binary envelope contains an eight-byte magic (`52 53 4c 53 56 4b 00 01`),
one byte for suite 1 (AES-256-GCM), one for the slot count (1 or 2), and a
16-byte random volume ID. It then contains fixed 61-byte slots in order:
one-byte slot number (1 primary, 2 recovery), 12-byte random nonce, and the
32-byte encrypted volume key with a 16-byte tag. Reject truncated headers,
trailing data and noncanonical slots. Associated data is the entire
26-byte prefix plus the slot number; removing a slot and changing the count
invalidates the remaining tag. Each slot is authenticated independently.

All labels start with ASCII `rustle-sync/storage-v1/` and contain no
terminator. For slot wrapping, HKDF-SHA-384 derives a 32-byte key from
the external 32-byte credential with the volume ID as salt and label
suffix ASCII `wrap/` followed by the raw slot byte. For database and file
keys, derive separately from the volume key with the same salt and label
suffixes ASCII `database` and `files`. Rewrapping produces new nonces but
does not itself persist or rotate anything on disk.

### What must be protected

| Data | Requirement |
| --- | --- |
| SQLite and [auxiliary files](https://www.sqlite.org/tempfiles.html) | Use a maintained authenticated page encryption implementation shared by both daemons. Protect database pages in the main file, WAL and rollback journals. Keep sensitive temporary tables and sort files in memory or encrypted. Never export an unprotected database as a backup. |
| Keys and metadata | Cover `folders.config.key`, advanced private keys and invitations, device-link secrets, transfer job keys and links, private paths, indexes and diagnostics. Apply the same protection to copies outside SQLite. Never persist a higher-privilege credential on a replica. |
| Files managed by the daemon | Protect piece caches and partial prefixes, archive payloads, device-link files, transfer staging and temporary copies. Use opaque physical names for private paths. Keep plaintext installation files inside the trusted destination with restricted permissions. |

For private files outside SQLite, use bounded, independently authenticated
chunks with [AES-256-GCM](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.2).
Use a fresh object key per immutable generation, unique nonces per key and
authenticate the volume, purpose, object, generation, position and length.
Authenticate the expected extent to detect truncation. On restart, reuse
verified ciphertext and allocate a new generation if nonce state is uncertain.
Verify before serving or installing. Make data durable before committing
references and retain the previous complete generation until commit.

### Portable ciphertext recovery

Keep a self-contained recovery index beside the replica ciphertext under
`.sync/Recovery/`. Include only public verification material, signed encrypted
manifests and references to ciphertext blocks. Exclude local credentials,
plaintext paths, private settings and local unlock keys. Preserve the original
share ciphertext independently of the local volume key. Publish a complete
index atomically after its blocks are durable. Keep incomplete work private.

With every daemon stopped, a trusted device must be able to restore from
this index and the payloads using D or E for an F replica, or a writer or
reader key for the new share format. Verify the share binding, signatures,
inventory and blocks before installing any output. Neither a replica key
nor a volume unlock credential grants share decryption rights on a replica.
Never sync this local recovery directory as user files.

For ADR 0003 snapshots include the signed parent headers needed to verify
ancestry offline. A recovery index can be replayed along with its payloads.
Keep the live checkpoint in protected state. An explicit historical export
must leave that checkpoint and the live working tree untouched.

## Opening a volume

1. Acquire the exclusive `daemon.lock` in the volume root before opening
   or modifying state. Only one daemon may own a volume at a time.
2. For a new, empty volume, initialize protection before the first database
   write. For an existing volume, authenticate `volume.key` and unlock
   `rustle-sync.sqlite3` before reading records or running migrations.
   Reject missing credentials, a bad tag or an unknown suite without
   creating replacement state or falling back to plaintext.
   Enable foreign keys. Run the shared initialization SQL only on a new
   volume. Restrict private state to the service account.
3. Check both `application_id = 0x52534c53` (1381190739) and
   `user_version = 1`. Reject unknown formats and invalid or unsupported
   records without replacing or rewriting them.
4. Commit related updates in one transaction. Preserve extension fields
   outside the writer's scope. In JSON, use UTF-8 strings and JSON booleans.
   Object order and whitespace have no significance.

## Identity and folder registrations

Persist device settings, pause state, folder preferences, selections and
exclusions across handoffs. In this document, `settings.peer_id` means
the JSON value in the `settings` row whose `name` is `peer_id`. Keep these
identifiers distinct.

| Identifier | Representation and lifetime |
| --- | --- |
| Device ID | `settings.peer_id`, a JSON string of 40 hex digits (20 bytes). Allocate only when creating or importing a volume. Reject an existing database without this row, even before its first share. |
| Local folder ID | `folders.id`, opaque SQLite TEXT matching `[A-Za-z0-9_-]{1,128}`. Use it as one path component and as the stable reference for indexes, pieces and management records. |
| Network share ID | Derived from the share key for use on the wire. Never use a share secret as an identifier. |

Reserve `__master__` for device linking and `__job_<id>` for transfer
services. Ordinary folders must stay outside both namespaces.

The JSON object in `folders.config` requires a matching `id`, the share
`key`, a `name` and a `path`. Store an absolute path when connected and
JSON `null` when disconnected. Apply these defaults to absent options.

| Options | Type | Default |
| --- | --- | --- |
| `hosts`, `selected`, `excluded` | Arrays of UTF-8 strings | `[]` |
| `transferpriority` | Integer from 0 to 4 | `0` |
| `usehosts`, `deletetotrash` | Boolean | `true` |
| `override`, `paused`, `searchlan`, `searchdht`, `usetracker`, `relay`, `selective`, `service`, `legacy_placeholders`, `placeholders` | Boolean | `false` |

## Signed history and local files

### Snapshot checkpoints

For [ADR 0004](0004-snapshot-replay-and-rollback-protection.md), extend the
v1 draft with the following logical records in protected SQLite. Key history
by the pinned share ID so that changing a local folder ID or path cannot
reset it. These records are still absent from the current SQL script.

| Scope | Durable state |
| --- | --- |
| Per share | The set of verified head IDs, the signed headers and parent links needed to prove ancestry, and any required external checkpoint reference. Store IDs as 32-byte BLOBs. |
| Per snapshot | The inventory root, signed deletion records, verified pages and block availability. Keep each branch until a verified successor covers it. |
| Per local registration | Last complete snapshot, applied snapshot, and any pending install with its target ID, destination fingerprints and per-path progress. Track selective materialization separately from completeness. |

1. Serialize decisions per share. In one transaction compare the previous
   heads, store verified history and tombstones, update the heads and mark
   pending work. A partial payload must never erase the last complete copy.
2. If an external checkpoint is required, persist the pending update locally,
   then advance the independent record conditionally against its previous
   value. Reconcile any mismatch before publishing or applying changes.
   A crash between stores must be recoverable from either daemon.
3. Stage and verify data. Under the same serialization rule, recheck the
   heads and destination before each replacement or deletion. Record
   durable progress so restart can recognize a completed operation without
   repeating it against a recreated file. Commit the resulting index and
   applied ID together. On ambiguity, preserve local edits and stop.

On restart, import or handoff, validate the checkpoint and recover pending
operations before scanning or advertising changes. Never reset history on
eviction, interrupted download, cache cleanup or reattachment. Prune old
payloads only when unused. Retain ancestry and deletion evidence needed
for replay checks. Missing or corrupt history on an established share blocks
live changes. A backup of this same volume cannot serve as the independent
checkpoint for detecting rollback of the whole volume.

### Index and fingerprints

Each `files` row stores a local folder ID, a relative `path` of raw byte
segments joined by `/`, a signed bencoded `entry` and optional bencoded
`stamp` and `info` BLOBs. Preserve non-UTF-8 names byte for byte. Match
the database path to the signed wire path and verify signatures against
the share's authorization before using entries. Never re-sign an imported
entry to make it parse. Keep a signed tombstone (`state = 2`) even when
the file is absent.

Validate index paths at startup even for disconnected registrations, without
mounting or scanning their previous roots.

A fingerprint is a bencoded list used to detect local changes.

| Object | Fingerprint |
| --- | --- |
| Regular file | `[device, inode, size, mtime_ns, ctime_ns]` |
| Directory | `[device, inode, mode]` |
| Symlink | `[device, inode, target_bytes]` |
| Extended attribute | Uses `[b"xattr", device, inode, SHA-1(value)]` |

Device, inode and size are nonnegative integers. Both times are signed
nanoseconds since the Unix epoch. A missing or changed fingerprint calls
for revalidation. It does not invalidate a signed version, justify a
tombstone or authorize publication of a previously remote file.

Legacy Rust xattr rows that store a parent-file fingerprint must not
be used to infer deletion. Refresh that fingerprint only after observing
the attribute. If the filesystem cannot read an attribute, keep the signed
entry; do not treat the failed read as confirmed absence.

When evicting a local copy, clear the file and its attribute fingerprints
in the same transaction. Keep the signed entries. After eviction or a root
change, advertise only locally available pieces. Re-selecting a file can
restore a missing attribute from the same signed version without replacing
a concurrent local edit.

### Partial downloads

Each `partial_files` row carries the signed entry, bencoded piece metadata
and an optional `baseline` fingerprint for the predecessor file. Store
verified pieces for current share families relative to the volume root
using this layout.

```text
pieces/<folder-id>/<lowercase-hex-signature>/<decimal-piece-index>
pieces/<folder-id>/<lowercase-hex-signature>/<decimal-piece-index>.partial
```

Indices start at zero without leading zeros. The second form holds an
incomplete prefix. Make payloads durable before publishing references
to them. Recheck pieces against the signed version's digests before
reuse or serving.

For the proposed encrypted shares in ADR 0003, keep the descriptor,
signed snapshot root, inventory pages, object references and completion
state separately from legacy per-path signatures. Address resumable pieces
by folder, a fixed-length digest of the canonical snapshot message, object
ID and piece index. A snapshot can cover many objects. Never use the
composite signature as a filename or infer a deletion from a missing block.

### Selective-sync placeholders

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
Remove an unchanged owned marker even when a directory or symlink
replaces its file.

### Archives

Keep one `archives` catalog. Preserve the local folder, share root, archive
ID, original path and stored path. Paths use raw bytes. Resolve the stored
path under the share's `.sync/Archive/`. Preserve restore and retention
behavior across daemon switches.

- `archived_at` counts nanoseconds since the Unix epoch.
- `mode` holds permission bits and `stamp` fingerprints the stored file.
- `hash` is the share's digest of the concatenated archived piece digests.

### Ciphertext-only F replicas

An F key uses a regular folder row (`service: false`) without a plaintext
decryption key. Keep the signed encrypted manifest and encrypted path bytes
in the index and the backing files under their wire ciphertext names.
Reopen them in place. Never reconstruct a missing version by scanning the
payloads as plaintext. A D or E key can restore data from the F index and
payloads. An F key alone cannot decrypt them.

## Advanced shares

Join `advanced_shares.folder` to the local folder ID and store an empty
string in the folder's `key`. Encode `advanced_shares.data` as a bencoded
dictionary. Preserve identity, authority and membership decisions on handoff.
A disconnected owner can inspect members and reconnect using the same
registration ID. Use the configured name in lists and invitation links.
Creating an invitation must leave the complete folder configuration intact,
including known hosts in their original order.

An untagged record must satisfy the existing `advanced` schema below.
Reject unknown protocols, unsupported versions and mixed or incomplete
records without rewriting them. Never retry a failed parse as another
protocol.

### Existing advanced shares

- `identity` is required. It contains `name` as UTF-8 bytes and the private
  keys `access`, `authority` and `file` as PKCS#8 PEM byte strings. Encode
  `owner` as the integer 0 or 1.
- Enrolled shares store certificate DER in `root` and `access`. The `acl`
  dictionary holds signed `entries` in canonical ACL entry-ID order and a
  `hash` equal to SHA-1 of the concatenated per-entry hashes. Preserve the
  original signed encodings. Verify the chain and signed ACL on reopen.
  Never infer access from missing fields or a cached role, or reconstruct
  signatures with a new local key.
- Owners index `invites` by SHA-1 of the raw invitation secret and `members`
  by Keccak-256 of the bencoded public-key dictionary. Each member has a
  name and `public_keys` for the same three key slots. Optional fields are
  `tunnel_revocation` (0 or 1), `access_cert` (DER) and `denied` (1).
  A member without a certificate or denial is pending.
- Unenrolled members keep the invitation's `share` and `invite` bytes.
  A consumed or denied invitation has an empty `invite`. Preserve terminal
  denial (`denied = 1`) and enrolled-member revocation (`revoked = 1`).

Create the folder metadata and first advanced record in one transaction.
Commit each ACL change with its enrollment or membership update. Stale
metadata writes must never roll back an ACL change or revocation.

### Post-quantum advanced shares

[ADR 0005](0005-post-quantum-advanced-sharing.md) extends this v1 draft.
Keep `user_version = 1`. In `advanced_shares.data` require the byte string
`protocol = advanced-pq` and integer `version = 1` for this protocol.
Preserve the pinned descriptor and share ID, protected local key pairs by
purpose, signed device credentials, invitation reservations and terminal
decisions. Only the owner stores the authority private keys. Keep pending
joins separate from active grants.

In protected SQLite, key the signed ACL history, grant cutoffs and
[snapshot checkpoints](#snapshot-checkpoints) by the pinned share ID.
Commit each ACL tip (epoch and digest), membership change, revocation and
associated snapshot heads together. Preserve unresolved branches and
migration progress. Verify both histories before resuming transfers after
handoff. A build unable to preserve this state must refuse the volume
before writing. Keep older builds off such volumes.

## Device linking

The `__master__` registration has `service: true`, an M key and the stored
path of its device-link directory under the volume. Reuse this path on
restart. The folder uses the same signed SQLite index format as other
folders. These files use the bencoded device-link protocol structures.

```text
identity.dat
devices/<Base32 device-id>/info.dat
devices/<Base32 device-id>/folders/<lowercase-hex-share-id>.dat
```

Preserve identity bytes, device information and advertisements, including
deleted advertisements. Unlinking removes the authoritative registration
and its index. A leftover directory cannot recreate a registration.

## One-time transfers

`transfer_jobs.id` matches the JSON object's `id`. The opaque job ID follows
the folder-ID grammar with a 120-byte limit to leave room for `__job_`.
Keep this service registration stable for index and piece references.
Under `.TransferJobs/<job-id>/` the sender uses `staging` and the receiver
uses `recv`. The job's `staging_path` points to the active directory.

| JSON fields | Encoding |
| --- | --- |
| Required | `id`, `master`, `job_type`, `state`, `name`, `key`, `dest_path`, `staging_path`, `created_at` |
| Times | `created_at`, `ttl`, `expiration` and `finish_time` use seconds |
| Totals and manifest | `total_size` in bytes, `total_files`, optional `tree_hash` as unpadded Base32 |
| Arrays | `sources`, `delivered_files`, `hosts` |
| Other fields | `usehosts`, `searchlan`, `searchdht`, `usetracker`, `relay`, `link`, `error` |

The on-disk job type numbers are 0 master transfer, 1 continuous master,
2 slave transfer, 3 script only, 4 send shared files and 5 receive shared
files. One-time file jobs use 4 or 5. State numbers are 0 invalid,
1 awaiting commit, 3 working, 7 seeding, 10 finished, 11 expired and
12 error. Reserve 13 for the API state-version marker. Reject unsupported
types and states.

A source contains absolute `src_path`, relative `tree_path`, boolean
`is_dir`, `size` in bytes and a `files` array of snapshots. Each snapshot
has absolute `path`, relative slash-delimited `tree_path`, `size`, `mtime_ns`
and optional `ino`. Compare the snapshot with the source before serving it.
Each delivered record contains `tree_path`, absolute `dest_path` and `size`
in bytes. Persist the final conflict-resolved destination so a completed
job cannot deliver a second copy on restart.

## Discovery and diagnostics

Keep `settings.dht_node_id` as a 40-digit hexadecimal JSON string distinct
from the peer ID. Preserve it across handoffs. The optional caches
`discovery.dht_routing` and `discovery.tracker_cache` may be ignored or
rebuilt. Routing maps socket-address strings to 20-byte JSON arrays.
The tracker cache holds `source` and a fetched configuration object `conf`.

Keep bounded management history in `diagnostic_events` and
`diagnostic_alerts`. Event IDs increase across daemon switches. Store UTC
times in whole Unix seconds and boolean columns as 0 or 1. Historical
events may reference a removed folder by its local registration ID.
Keep counters and sampling buffers in memory. Exclude request bodies,
credentials and share keys from the journal. Initialize missing diagnostic
tables from the shared SQL on earlier v1 volumes as an additive change.

## Consequences and compatibility

- Define protection directly in v1. Keep `user_version = 1`. An existing
  plaintext development database may have the same version number.
  Allow only an explicit offline copy into a new protected volume, preserving
  the source. Verify keys, identity, signed history, archives and resumable
  pieces before switching. Never silently initialize, downgrade or overwrite
  an existing volume. After v1 is finalized, incompatible changes to field
  meaning require a new version even if the SQL layout stays the same.
- Before freezing v1, specify the header bytes and wrapping suite, database
  codec and parameters, file framing, derivation labels, limits and shared
  positive and negative test vectors. Both builds must pass the
  [protection checks](../development.md#local-protection-checks) in both
  handoff directions. Current builds do not implement this layout or import.
- Reject unversioned Python and legacy Rust development volumes without
  rewriting them. The separate `migrate` command imports a supported,
  stopped external client into a new v1 volume. It does not upgrade these
  development volumes.
- A matching header alone cannot establish safe interchange. Use separate
  volumes until the deployed builds pass the [handoff checklist](../development.md#handoff-checklist).
  Run the [storage checks](../development.md#verify-local-storage) with
  disposable data.
