# ADR 0001 — Share one local storage format across Python and Rust

English | [简体中文](0001-local-storage-format.zh-CN.md)

**Status** Draft · **Format** v1 · **SQLite baseline** [#7](https://github.com/zhongkechen/rustle-sync/pull/7)

This draft defines the **target v1 format** for both daemons. The SQLite
baseline shipped in `v0.6.0`, while the protected-volume and encryption
extensions below remain draft and unimplemented. Earlier development volumes
carry no compatibility or migration requirement. Rust and Python at the same
revision must agree on the whole format, including interrupted operations.

**Implementation status.** The daemons share a SQLite schema. The protected
layout, recovery generations, snapshot records and other requirements below
extend that baseline. Current builds can store recoverable share keys and
private keys. Treat the volume and its backups as credentials.

## Terms and scope

| Term | Meaning |
| --- | --- |
| Volume | The private state directory selected by `--storage` for one node, including its database and managed payloads. It can be an ordinary directory or a mounted filesystem. |
| Node and daemon | A node is the persistent device identity. A daemon is the Python or Rust process currently using it. |
| Share and registration | A share is a network identity and its signed history. A registration associates it with local preferences and, while connected, a directory. |
| Share root | The mounted directory of user files or replica ciphertext. Its local `.sync/` metadata belongs to that root, outside the volume. |
| Piece and object | A piece is a unit of transfer. An object is a stored sequence of bytes. A generation identifies one immutable version of that object. |
| Snapshot and checkpoint | A snapshot commits to an inventory and its parents. A checkpoint records the verified heads a node has accepted. Download and installation can lag behind it. |
| Handoff | Stop one daemon and start the other on the same volume and mounts with the same unlock credentials. |

Storage v1 and its database version are independent of share formats such as
`v5` and the transport policy. Importing Resilio Sync state and changing a
share's network protocol are separate operations.

## Context

The Python and Rust daemons can act as the same node at different times.
Synchronizing the files alone cannot recover its identity, approvals, signed
deletions or partially received versions. Rebuilding those records from a
directory scan could publish an unintended change or lose an access decision.

## Decision

Both daemons use one versioned format under `--storage`. Stop the current
daemon before starting the other with the same volume and mounted share
paths. For an encrypted volume, give both daemons access to the same local
unlock credential. Both implementations read and write v1 directly without
invoking the other runtime, exporting state, copying payloads or rejoining
shares.

Local storage encryption is optional in v1 and independent of login. Plain
storage is the default for new volumes. An upgrade or implementation handoff
preserves an existing volume's protection mode rather than converting it.

The [shared SQL](../../resources/sql/storage-v1.sql) implements the base
tables below. This ADR also specifies the records required for protected
storage and pending work. A SQLite transaction commits related metadata
together. Large payloads stay on the filesystem for reuse across handoffs.
Keep the encoding independent of language-specific types.

### Alternatives

Keeping separate formats would require a converter in each direction.
Every switch would have to translate signed history, credentials and
incomplete transfers without loss. A shared database avoids that conversion
but requires coordinated format changes. Keeping all payloads in SQLite
would also put large transfers and archives on the metadata write path.
With separate files, writers must order payload and metadata updates carefully.

## Volume and share layout

```text
<storage>/
  daemon.lock
  volume.key
  rustle-sync.sqlite3
  objects/<object-id>/<generation>
  .SyncUser…/
  .TransferJobs/<job-id>/{staging,recv}/
<share-root>/
  .sync/{IgnoreList,StreamsList}
  .sync/<path-hash>.!sync
  .sync/Archive/
  .sync/Recovery/
  .sync/EncryptedStreams/<path-hash>
```

`daemon.lock` is the process lock. Keep SQLite sidecars beside the database.
A plain volume uses ordinary SQLite and stores private files at their usual
paths. It does not create `volume.key` or use the protected object layout.
For an encrypted volume, `volume.key` unlocks the database with an external
credential. `.SyncUser…/` and `.TransferJobs/` then describe **logical paths**
after unlock; store their private contents as protected objects under volume
`objects/`. Store encrypted archives in `.sync/Archive/objects/` under their share root.
The raw `.!sync` entry above is for the current plain-volume runtime only.
The two path components are lowercase hex for the 32-byte object ID and
32-byte generation. Do not retain a plaintext mirror.

The root's optional `IgnoreList` and `StreamsList` are user-managed local
rules. Preserve them in place. Exclude `.sync/` from user synchronization.
A replica's portable recovery data has its own layout below. A full backup
requires a consistent stopped volume, associated roots and their metadata,
and, for encrypted volumes only, an independently held unlock credential.
Copying the database alone
omits payloads. The lock file conveys no ownership across machines.

### Base tables

The first column lists the primary key in order. Folder IDs and names use TEXT,
counts and times use INTEGER, and binary fields use BLOB. Only fields
marked `?` may be absent as SQL NULL in a valid record.

| Table (key) | Columns and encoding |
| --- | --- |
| `settings(name)` | `value` is one JSON value in TEXT. |
| `folders(id)` | `config` is a JSON object in TEXT. |
| `advanced_shares(folder)` | `data` is a bencoded dictionary. |
| `files(folder, path)` | Binary wire path, bencoded `entry`, `stamp?` and `info?`. |
| `partial_files(folder, path)` | Same path and `entry`, required `info` and optional bencoded `baseline?`. |
| `partial_stage_progress(folder, path, piece)` | Binary wire path and entry `signature`; integer `piece` and durable byte `length`. |
| `archives(folder, root, id)` | Binary `root`, `path`, `stored`, `hash` and bencoded `stamp`, integer `archived_at` and `mode`, text `reason`. Unique on `(folder, root, stored)`. |
| `transfer_jobs(id)` | `data` is a JSON object in TEXT. |
| `diagnostic_events(id)` | Increasing INTEGER key, `time`, text `kind`, `level`, `folder?` and `message`, integer `unread`. |
| `diagnostic_alerts(folder)` | Text `message`, `first_seen`, `last_seen` and integer `acknowledged`. |

`folder` references `folders.id` with cascading deletion for advanced shares, files,
partials, partial stage progress and archives. Diagnostic references
survive removal. Disconnecting only clears the registered path. Removing
a registration must preserve share history needed for replay checks.

### Additional v1 tables

These draft tables are pending incorporation into the shared SQL. Each row
contains the primary key shown and a `data BLOB NOT NULL` column holding a
canonical bencoded dictionary. Key fields are required. `folder` and `job`
are TEXT references to `folders.id` and `transfer_jobs.id`. `purpose` is
INTEGER. Other key fields are raw BLOBs. Use 32-byte IDs for snapshot
history. Encode field names and symbolic values as ASCII byte strings,
flags as integers 0 or 1 and optional fields by omission. Store signed
protocol records as their original byte strings.

| Table (key) | Fields in `data` |
| --- | --- |
| `object_refs(folder, purpose, root, path)` | `parts` is the ordered object list below. Use the absolute root bytes for archives and an empty root otherwise. |
| `share_history(share_id)` | `protocol`, pinned `descriptor`, sorted list `heads` and optional `external` checkpoint reference. During an external commit keep `prior_heads` and `pending_heads`. |
| `snapshots(share_id, snapshot_id)` | Signed `header`, ordered `parents`, inventory `root`, signed deletion evidence `deletions` and integer `complete` (0 or 1). |
| `snapshot_items(share_id, snapshot_id, digest)` | `kind` (`page` or `block`), `length` and verified local `parts` or a replica ciphertext block reference. A missing row conveys no availability. |
| `installations(folder)` | `share_id` and independently optional `last_complete`, `applied` and `target` IDs. Keep `base` when the target has a predecessor on disk. |
| `install_paths(folder, target, path)` | `operation`, `phase`, `before`, `expected` and, once known, `after`. Use raw local path bytes, fingerprint lists and an explicit `absent` byte string for a missing path. |
| `deliveries(job, tree_path)` | `dest_path` bytes, `size`, raw SHA-256 `digest` of the verified file and `phase` (`planned` or `complete`). |
| `acl_history(share_id, digest)` | For `advanced-pq`, the signed `revision`, `epoch`, `previous` digest when present and grant `cutoffs`. Keep `acl_tip` as `[epoch, digest]` in the share history. |

Registration removal cannot cascade into share or ACL history. Remove local
references only after pending work is resolved or explicitly cancelled.
For private snapshot items use protected objects with purpose 1. Keep
public replica ciphertext independent of the volume key. A snapshot item
belongs to its snapshot. A path plan belongs to the matching
installation. Reject dangling or inconsistent references.

### Encoding rules

Use UTF-8 JSON without duplicate member names, isolated surrogates or
implicit type conversions. Distinguish SQL NULL, JSON `null`, empty strings
and empty arrays. Use canonical bencode for binary records. Byte strings
carry a decimal byte length, integers use minimal decimal notation and
dictionary keys are unique and sorted by raw bytes. Keep signed bytes
unchanged. Reject invalid lengths, duplicate keys and trailing bytes.

A relative path consists of nonempty raw components joined with byte `2f`
(hex). Reject absolute paths, NUL, `.`, `..` and reserved internal paths
when resolving user files. Compare paths byte for byte without Unicode
normalization. Keep absolute configuration paths as UTF-8 text. If a name
cannot be represented on the target filesystem, preserve the record and
report the conflict without substituting a different name.

## Local protection in v1

### Select the volume protection mode

Both implementations support the same `serve --storage-protection auto|plain|encrypted` policy. `auto` is the default: a new empty volume starts plain; an existing volume uses its recorded format. `plain` explicitly selects an ordinary SQLite volume and unencrypted daemon-managed files. `encrypted` requires full volume protection before normal writes. Encrypted mode becomes usable only after the protected database and all private file paths are connected and verified. Until then, both daemons reject `encrypted` and protected-volume opens before writing state.

Treat any `volume.key` directory entry, including a broken symlink or invalid header, as a protected-format candidate. An explicit `plain` request must refuse it. An unrecognized database, ambiguous partial initialization or a protection error must never be reinterpreted as plain. Explicit mode selection does not convert an existing volume. Converting existing data, in either direction, requires a separate verified migration; deleting `volume.key` is not a conversion.

Volume credentials are independent of Web UI login, management API credentials, transport keys and share keys. Plain mode needs no volume credential; the service-account permissions and common schema rules still apply. Plain volume copies and backups provide no application-level protection against offline disclosure. For encrypted volumes the requirements below apply.

Protect a stopped volume, daemon-managed files and backups against offline
disclosure and undetected modification. A running, unlocked daemon can
access its own state. The protection does not hide sizes or timing, prevent
rollback of a complete valid backup or encrypt the user's working tree and
restored output. Use filesystem protection for those plaintext locations.
[Transport](0002-hybrid-post-quantum-transport.md) and
[encrypted shares](0003-encrypted-shares-and-ciphertext-replicas.md)
have separate keys and lifetimes.

### Unlock and recovery

- Generate a random 256-bit volume key for each new encrypted volume. Keep only an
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

### Protected bytes and object references

Use this draft profile in both implementations. Offsets and sizes count
bytes. Integers in binary headers are unsigned, big-endian.

| File | Layout in order |
| --- | --- |
| `volume.key` | Magic `52534c53564b0001` (hex), suite `01`, one-byte slot count (1 or 2), 16-byte random volume ID, then 61 bytes per slot. |
| Key slot | One-byte number (1 primary, then optional 2 recovery), 12-byte nonce, 32-byte wrapped key, 16-byte GCM tag. Authenticate the 26-byte prefix and slot number. |
| `rustle-sync.sqlite3` | SQLCipher 4 compatibility profile, raw 32-byte database key, 4096-byte pages, page authentication enabled, memory-only temporary storage. |
| Protected object | Magic `52534c534f460001` (hex), one-byte purpose (1 piece, 2 archive, 3 device link, 4 transfer), object ID, generation, 8-byte plaintext length. Follow the 81-byte header with a 16-byte tag for empty chunk 0, then 1 MiB ciphertext chunks each followed by a 16-byte tag. Only the final chunk may be shorter. |

Use HKDF-SHA-384 with the volume ID as salt, 32-byte output and ASCII
prefix `rustle-sync/storage-v1/` without a terminator. For suite 1 wrap
with AES-256-GCM. Derive each wrapping key from its 32-byte external
credential using suffix `wrap/` followed by the raw slot number. Derive
`database` and `files` from the volume key. Derive each object key from
`files` with suffix `immutable-object/` followed by the complete header.
For each chunk use the 12-byte index as nonce and authenticate volume ID,
header and nonce in that order. Reject noncanonical slots, mismatched
references, truncated data and trailing bytes.

Add a protected SQLite mapping keyed by local folder ID, purpose and
logical path bytes. For archives also include the root. The `parts` field lists
ordered bencoded `[object_id, generation, length]` tuples, with raw 32-byte
IDs and lengths in bytes. Split payloads over 64 GiB into bounded objects.
Represent an empty file with one zero-length object. Commit the map with
the owning record. Reclaim a generation only after its last durable
reference is gone. An uncommitted file cannot establish a registration.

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

Use `CURRENT` in `.sync/Recovery/` to select one complete generation.
Store its 32-byte ID as 64 lowercase hex characters and LF. For F, use the
SHA-256 of the canonical encoded index as the generation ID (a local locator,
not a share signature). The selected
`<id>/index` is a bencoded dictionary with `format` (`F` or `v5`), raw
`share_id` and the following format-specific fields.

| Format | Fields in the index |
| --- | --- |
| `F` | Raw `public` key and `entries` sorted by wire path. Each entry stores `path`, `entry`, optional `info` and ordered `blocks`. Preserve signed deletions with an empty block list. |
| `v5` | `descriptor`, `snapshot_id`, signed `headers` sorted by ID, `pages` in inventory order and `blocks` in the signed reference order. |

Each block reference is `[length, digest]` with the byte count and raw
SHA-256 digest of the original ciphertext. Store immutable
payloads under `blocks/<lowercase-hex-digest>` within the recovery directory.
Local digests locate bytes. Verify them against the signed share records.

Write and sync the new blocks, index and containing directories before
atomically replacing `CURRENT` and syncing its directory. Keep the old
index until that commit. Preserve all blocks referenced by retained
indexes, even when an F wire name is reused or deleted. Never refer only to a mutable live file.
After interruption read only the selected generation. Never guess from timestamps.
An invalid selector or missing block stops recovery without changing output.
F authenticates individual entries and cannot prove global completeness
or freshness. Do not apply the v5 snapshot guarantee to F.

For ADR 0003 snapshots include the signed parent headers needed to verify
ancestry offline. A recovery index can be replayed along with its payloads.
Keep the live checkpoint in protected state. An explicit historical export
must leave that checkpoint and the live working tree untouched.

## Opening a volume

1. Acquire the exclusive `daemon.lock` in the volume root before opening
   or modifying state. Only one daemon may own a volume at a time.
2. Validate the requested mode against the detected format before opening
   the database for writes. Initialize new encrypted volumes before the
   first database write. On existing encrypted volumes, authenticate
   `volume.key` and unlock `rustle-sync.sqlite3` before reading records.
   Reject mode mismatches, missing credentials, a bad tag, an unavailable
   provider or an unknown suite without creating replacement state or
   falling back to plaintext. Enable foreign keys on both modes. Run the
   shared initialization SQL only on a new volume. Restrict private state
   to the service account.
3. Check both `application_id = 0x52534c53` (1381190739) and
   `user_version = 1` when opening v1. A newer daemon may migrate a recognized
   stable format only through the upgrade procedure below. Reject unknown
   formats and invalid or unsupported records without replacing or rewriting
   them. Validate all required tables, registrations, references and job states
   before cleanup or ordinary writes.
4. Commit related updates in one transaction. Preserve extension fields
   outside the writer's scope. In JSON, use UTF-8 strings and JSON booleans.
   Object order and whitespace have no significance.

## Identity and folder registrations

Connected numeric share registrations persist local root observations in
`folders.config.root_identity` as two unsigned integers `[st_dev, st_ino]`.
For a newly verified registration, create `.sync/ID` atomically via a
temporary file and no-replace rename or hard link if absent (falling back to
exclusive creation on volumes that support neither, such as exFAT): the actual
share identifier followed by the signed 64-bit local folder ID in little-endian
order (28 bytes for a normal A/B share). Never overwrite an existing ID. On
first-time binding, an existing share-only marker or a marker for the same
share with an earlier 8-byte local folder ID is accepted and its full hash is
bound. Store the SHA-256 of the complete observed ID bytes in
`folders.config.root_id_hash` (64 lowercase hex characters). Missing,
truncated, changed or symbolic-link markers cannot authorize a bound root.
These fields are local observations, not signed network history.

`root_volume_uuid` is a verified nonzero 16-byte filesystem volume UUID as
32 lowercase hex characters, queried from the opened root directory: APFS
on macOS, ext-family and XFS on Linux. Linux uses FS_IOC_GETFSUUID or the
filesystem-specific ext4/XFS ABI when available. Btrfs additionally requires
`root_subvolume` (48 lowercase hex characters: 8-byte little-endian tree ID
followed by 16-byte subvolume UUID; when `BTRFS_IOC_GET_SUBVOL_INFO` is
unavailable unprivileged, `statx(STATX_SUBVOL)` supplies the nonzero tree ID
with a zero UUID).
No path, mount name, ephemeral device number or generic statfs ID is treated
as a persistent volume identifier. Unsupported filesystems or inaccessible
ioctls retain the exact pair check; they cannot automatically accept a
renumbered device.

Only a previously verified matching complete ID hash, filesystem UUID,
optional Btrfs subvolume and inode allow a changed device number. Copying
only the ID onto a new directory or volume never authorizes it. Rebase the
device component of file observations and partial predecessor fingerprints
on that old root device in one SQLite transaction with the new root pair.
Leave other devices, other fingerprint fields and signed entries unchanged.
A known UUID/subvolume that is missing or differs also fails when the
numeric pair matches. A legacy record lacking the ID hash or UUID must
match its full prior pair before backfill; a populated index without a
pair still requires the existing local file witness. The full observed
identity must remain unchanged during a scan or signed removal.

A missing or different root must not produce deletions. Restore the actual
mount and original ID, or independently verify the intended directory and
explicitly disconnect/reconnect to reset its local identity and observations.
Do not copy an ID as a substitute for that verification. A byte-for-byte
clone retaining filesystem UUID, inode, subvolume and ID is not
distinguishable by these identifiers; avoid duplicate filesystem UUIDs.
Older binaries do not enforce the new fields; use updated implementations
for handoffs relying on this protection.

Persist device settings, pause state, folder preferences, selections and
exclusions across handoffs. In this document, `settings.peer_id` means
the JSON value in the `settings` row whose `name` is `peer_id`. Keep these
identifiers distinct.

| Identifier | Representation and lifetime |
| --- | --- |
| Device ID | `settings.peer_id`, a JSON string of 40 hex digits (20 bytes). Allocate only when creating or importing a volume. Reject an existing database without this row, even before its first share. |
| Local folder ID | `folders.id`, opaque SQLite TEXT matching `[A-Za-z0-9_-]{1,128}`. Use it as one path component and as the stable reference for indexes, pieces and management records. |
| Network share ID | Derived from the key, certificate or pinned descriptor according to the protocol. Never use a share secret as an identifier. |

Reserve `__master__` for device linking and `__job_<id>` for transfer
services. Ordinary folders must stay outside both namespaces.

The JSON object in `folders.config` requires a matching `id`, the share
`key`, a `name` and a `path`. Store an absolute path when connected and
JSON `null` when disconnected. The required `format` string selects the
key family (`A`, `B`, `G`, `H`, `D`, `E`, `F`, `M`), `v5`, `advanced` or
`advanced-pq`. Check it against the credential and associated records.
For v5 preserve the portable key with its role and pinned ID as defined
in [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.md). Store the
verified descriptor with its share history. A replica stores only its
replica key. Advanced registrations use an empty `key` and exactly one
matching advanced record. Apply these defaults to absent options.

| Options | Type | Default |
| --- | --- | --- |
| `hosts` | Ordered array of UTF-8 endpoint strings | `[]` |
| `selected`, `excluded` | Arrays of lowercase hexadecimal paths | `[]` |
| `transferpriority` | Integer from 0 to 4 | `0` |
| `usehosts`, `deletetotrash` | Boolean | `true` |
| `override`, `paused`, `searchlan`, `searchdht`, `usetracker`, `relay`, `selective`, `service`, `legacy_placeholders`, `placeholders` | Boolean | `false` |

Encode every selection and exclusion as lowercase hex of the complete
relative **local** path bytes, including separators. For example, `a/b`
becomes `612f62` and `a/` followed by byte `ff` becomes `612fff`. Decode
before matching components. Reject malformed encodings and invalid paths.
This encoding applies only to the stored lists. `legacy_placeholders`
identifies placeholder handling for Resilio imports.

My Devices standard registrations may also contain `native_group` (the
40-character lowercase hex M-share ID), `native_id` (a signed 64-bit JSON
integer, opaque group-wide folder ID), and `native_pending` (boolean,
default false). Both ID fields are absent/null or present together; they
are distinct from the local registration's `id`. A pending initial
publication is persisted before writing the group record, and cleared
after successful publication. Never re-create a missing group record
merely because an already-published mapping remains on disk.

### Node settings

Persist the effective choice when changed. Absent optional preferences
use startup defaults. Device identity and enrolled keys have no fallback.

| `settings.name` | JSON value |
| --- | --- |
| `peer_id`, `dht_node_id` | Separate 20-byte IDs in lowercase hex. |
| `device_name`, `paused` | UTF-8 display name and manual pause boolean, respectively. |
| `folders_storage_path`, `files_default_path`, `files_default_show_always` | Absolute folder and receive destinations, then a boolean for showing the receive location. |
| `default_sync_level` | Integer 0 disconnected, 1 selective, 2 fully synced. |
| `sync_trash_ttl`, `share_file_ttl` | Nonnegative retention days and link lifetime seconds. Zero disables the corresponding expiry. |
| `transfer_rates` | Object with integer `dlrate` and `ulrate` in KiB/s. Store unlimited as −1. |
| `weekly_schedule` | Object with boolean `enabled` and up to 168 nonoverlapping `rules`. Each has integer `day` (Monday 0 through Sunday 6), local hours `0 ≤ start < end ≤ 24` and `down_limit`, `up_limit` in KiB/s. Setting both limits to zero pauses transfers. |
| `public:<folder-id>` | Verified 32-byte public key in lowercase hex for a key-based registration when needed to verify its stored entries. Remove with that registration. |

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
| Per local registration | Last complete snapshot, applied snapshot, and any pending install with its target ID, base applied ID, destination fingerprints before and after each operation (including absence), and per-path progress. Track selective materialization separately from completeness. |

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

Store the operation (`replace` or `delete`), expected result digest or absence
and phase (`planned`, `complete` or `blocked`) before advancing to the next path.
Commit the plan before modifying the filesystem. After syncing the result
and its parent directory, persist the observed result. A changed head
suspends the plan under [ADR 0004](0004-snapshot-replay-and-rollback-protection.md#interrupted-installation).

On restart, import or handoff, validate the checkpoint and recover pending
operations before scanning or advertising changes. Never reset history on
eviction, interrupted download, cache cleanup or reattachment. Prune old
payloads only when unused. Retain ancestry and deletion evidence needed
for replay checks. Missing or corrupt history on an established share blocks
live changes. A backup of this same volume cannot serve as the independent
checkpoint for detecting rollback of the whole volume.

### Index and fingerprints

The following entries apply to shares with per-path signatures. Snapshot
shares keep their signed inventory separately. Preserve these bencoded fields.

| Record | Contents |
| --- | --- |
| `entry` | Dictionary with `main` and a 64-byte `sig`. Optional integer `have` is an availability hint. Recompute it from verified local pieces. |
| `main` | List of path components in `path`, `owner` bytes, version time `time` in seconds, owner counter `otime` when present, integer `type` and `state` (1 live, 2 deleted). |
| Type-specific metadata | 1 regular file, 2 directory, 3 symlink, 5 extended attribute. Preserve applicable `size`, `perm`, `mtime`, `write_times`, link target `link`, piece count `npieces` and digest `hash`. Keep advanced author `user` and encrypted metadata `epart` in the original wire representation. |
| `info` | Byte length `length`, positive `piece length` and concatenated piece digests `pieces` in index order. Preserve optional rolling checksums `rp` and encrypted digest list `epieces`. |

Verify the signed bencoding of `main` according to the share. A/B, D/E/F
and M sign its SHA-1 digest. G/H and `advanced` sign the encoded bytes.
G/H piece digests are 32 bytes, the other per-path families use 20.
Check counts, final piece size and the signed metadata digest before reuse.
A file without local pieces can still have a verified signed entry.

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
| Extended attribute | Uses `[b"xattr", device, inode, SHA-1(value)]`; an F replica ciphertext stream uses the regular file fingerprint. |

Device, inode and size are nonnegative integers. Both times are signed
nanoseconds since the Unix epoch. A missing or changed fingerprint calls
for revalidation. It does not invalidate a signed version, justify a
tombstone or authorize publication of a previously remote file.

Refresh an attribute fingerprint only after reading the attribute.
On read failure preserve the signed entry and leave its status unknown.

When evicting a local copy, clear the file and its attribute fingerprints
in the same transaction. Keep the signed entries. After eviction or a root
change, advertise only locally available pieces. Re-selecting a file can
restore a missing attribute from the same signed version without replacing
a concurrent local edit.

### Partial downloads

Before storing peer-supplied metadata in `partial_files`, verify at least one complete piece. An unfinished prefix is not evidence of a valid piece layout. For unencrypted files, accept only `length`, `piece length`, `pieces`, and optional `rp` (four bytes per signed piece).

Each `partial_files` row carries the signed entry, bencoded piece metadata
and an optional `baseline` fingerprint for the predecessor file. Use one
sparse staging file per destination under the share root:

```text
.sync/<uppercase-hex-sha1>.!sync
```

Hash the raw destination-relative path components, each followed by one
NUL byte, including the last. Store raw file bytes at their destination
offsets without a header. Use a ciphertext payload for a ciphertext-only
replica. The filename hash selects a location; it does not verify data.
The offset of zero-based piece `i` is `i × piece length`. Sparse holes and
file size alone never establish progress.

Use `partial_stage_progress` to track durable per-piece byte prefixes for
the current entry signature. Its path is the same slash-joined wire path
used by `partial_files`. Publish progress only after the corresponding
bytes are durable. An incomplete prefix cannot be served. Always recheck
complete pieces against signed metadata before reuse, regardless of any
bitmap or progress row. The older volume-local `pieces/` and share-local
`.sync/Parts/` formats are not read or written. Keep ADR 0003 protected
snapshot objects separate from this legacy-share staging format.

Open the staging location without following symlinks. Do not stage new
downloads in the volume when the share root is unavailable. Assemble into
a verified temporary file in the destination's own parent and recheck the
destination before atomic replacement, even when it is a separate mount.

The proposed encrypted-volume runtime must not write raw staging files
or fall back to the old cache. It requires protected object references
and a separate protected staging contract before it can be enabled.

For the proposed encrypted shares in ADR 0003, keep the descriptor,
signed snapshot root, inventory pages, object references and completion
state separately from legacy per-path signatures. Address resumable pieces
by folder, a fixed-length digest of the canonical snapshot message, object
ID and piece index. A snapshot can cover many objects. Never use the
composite signature as a filename or infer a deletion from a missing block.

### Example of a handoff during download

Consider an A/B registration `work` with a remote file `a/b`. Its selection
in `folders.config` is `["612f62"]`. The `partial_files` key is (`work`,
BLOB `612f62` in hex). The signed `main.path` contains the two byte strings
`a` and `b`. Suppose only piece 0 has been verified.

1. Write the verified piece at offset zero of the sparse `.sync/<path-hash>.!sync`
   file. Sync its bytes before committing progress and partial metadata.
2. Stop the writer. The second daemon checks the signed entry and staged
   bytes before counting the piece as available. An incomplete prefix
   never counts as a complete piece.
3. After verifying the remaining pieces and rechecking the destination,
   install the file atomically from a temporary file on the destination
   filesystem. Commit the completed row and retire partial state. Never
   erase the previous signed entry or the user's edits merely because the
   transfer stopped.

### Selective-sync placeholders

A managed `.rsls` placeholder is the following three ASCII lines, each
terminated by a single LF:

```text
Rustle Sync placeholder v1
The file is not on this device. Use Download in the Rustle Sync Web UI.
<64 lowercase hexadecimal tag characters>
```

The tag is SHA-256 over the raw 20-byte device ID, an ASCII colon, and the
UTF-8 local registration ID, in that order. It binds cleanup to the
registration and persists across daemon changes. Do not overwrite
existing files or remove foreign, changed, or `.rustlelink` files.
Remove an unchanged owned marker even when a directory or symlink
replaces its file.

### Archives

Keep one `archives` catalog. Preserve the local folder, share root, archive
ID, original path and stored path. Paths use raw bytes. Resolve `stored`
as a logical path within `.sync/Archive/` through `object_refs`. Preserve restore and retention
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

A type-5 wire path names an attribute beneath a regular file, so it cannot
be stored directly at that path. An F replica stores the verified ciphertext
attribute value as a regular file under `.sync/EncryptedStreams/<path-hash>`.
The lowercase 64-character hexadecimal name is SHA-256 of the canonical
bencoded list of already encrypted wire path components. Keep the original
signed path and piece metadata in the index, with the regular file
fingerprint of this ciphertext stream. A verified update atomically replaces
the ciphertext value; a signed tombstone removes the sidecar but retains its
index record. Never store plaintext attribute names or values on the F peer.
D/E offline recovery verifies both ciphertext and plaintext pieces, then
sets attributes on restored regular files. Unsupported output filesystems
report skipped attributes. Existing F replicas must resynchronize with an
authorized source that still holds the attributes to recover data omitted by
older versions.

In a mixed volume, select the credential parser by `format` and check the
service flag and associated record. An advanced registration
has an empty key. A valid unrelated registration cannot prevent recovery.
Require exactly one matching F source for the requested share and root.
A stopped portable copy must work without opening any node database.

## Advanced shares

Join `advanced_shares.folder` to the local folder ID and store an empty
string in the folder's `key`. Encode `advanced_shares.data` as a bencoded
dictionary. Preserve identity, authority and membership decisions on handoff.
A disconnected owner can inspect members and reconnect using the same
registration ID. Use the configured name in lists and invitation links.
Creating an invitation must leave the complete folder configuration intact,
including known hosts in their original order.

Require a byte string `protocol` (`advanced` or `advanced-pq`) and integer
`version = 1` in every advanced record. These identify the local record.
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
- `invite_expiry` maps the same invitation IDs as `invites` to integer Unix
  expiry timestamps. Entries without an expiry are inactive, as are expired
  entries. `invite_ids` maps the same wire routing IDs to separate random
  20-byte handles for the management API. Entries from development builds that
  recorded an expiry but no management handle are inactive and must be
  reissued; the invitation link and wire identifier formats do not change.
  Optional `invite_uses` maps the same invitation IDs to the remaining
  integer use count. A missing entry means the invitation is unlimited until
  expiry. A zero remaining count stops new applicants while existing requests
  for that invitation can still complete. Revocation removes the invitation,
  expiry, management ID and remaining-use records without changing ACLs or
  membership records.
- Owners index `invites` by SHA-1 of the raw invitation secret and `members`
  by Keccak-256 of the bencoded public-key dictionary. Each member has a
  name and `public_keys` for the same three key slots. Optional fields are
  `tunnel_revocation` (0 or 1), `access_cert` (DER), `denied` (1), and
  `request_invite` (the 20-byte invitation route). New pending requests
  record the original route; an owner may redeliver an explicit denial only
  for that route. An older owner record without a route does not establish
  which invitation was denied and must not be used to sign a new denial.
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
share protocol transition progress. Verify both histories before resuming
transfers after handoff. A build unable to preserve this state must refuse the volume
before writing.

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

Use uppercase unpadded Base32 for the 20-byte device ID. All three files
are bencoded dictionaries under the stored `.SyncUser…` logical root.

- `identity.dat` holds a UTF-8 `name` and `public_keys` and `private_keys`
  dictionaries. Each contains `access` and `authority` as RSA DER and
  `file` as the raw 32-byte Ed25519 public key or private seed.
- `info.dat` holds `peerid` matching the directory, `name`, `ip` and `mac`
  as bytes. Integers record `type`, `aod`, `def_mode`, `disconnected`,
  `cur_version`, `min_version`, `last_seen` in Unix seconds and
  `free_space`, `total_space`, `used_by_sync` in bytes.
- Each advertisement holds UTF-8 `name`, ASCII `secret`, Unix seconds
  `time` and integer `deleted` (0 or 1). Verify the share ID in its filename.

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
| Times | `created_at`, `expiration` and `finish_time` are integer Unix seconds. `ttl` is a duration in seconds. Zero means no expiry or no completion yet. |
| Totals and manifest | `total_size` in bytes, `total_files`, optional `tree_hash` as unpadded Base32 |
| Arrays | `sources`, `delivered_files`, `hosts` |
| Other fields | `usehosts`, `searchlan`, `searchdht`, `usetracker`, `relay`, `link`, `error` |

Only these combinations are valid for one-time file jobs.

| `master` | `job_type` | Allowed `state` |
| --- | --- | --- |
| `true` | 4 send | 1 awaiting commit, 7 seeding, 11 expired, 12 error |
| `false` | 5 receive | 3 working, 10 finished, 11 expired, 12 error |

Reject other combinations, including state 0 and API version marker 13.
States 3 and 7 require a matching `__job_<id>` service registration,
key and staging path. Validate the entire set before cleanup. A parse
failure never justifies deleting an index or dropping a job.

A source contains absolute `src_path`, relative `tree_path`, boolean
`is_dir`, `size` in bytes and a `files` array of snapshots. Each snapshot
has absolute `path`, relative slash-delimited `tree_path`, `size`, `mtime_ns`
and optional `ino`. Compare the snapshot with the source before serving it.

For each received file keep a protected delivery record keyed by job ID
and `tree_path`. Persist the final conflict-resolved absolute `dest_path`,
`size` in bytes, verified content digest and planned phase before installing
without overwriting. Sync the file and directory, then atomically record
completion and append the path, destination and size to `delivered_files`.

After interruption reconcile each plan against the recorded destination.
Confirm a matching installation once. Retry an uninstalled file at its
reserved path only if still safe. On ambiguity stop and retain both the
user's file and staged data. Never allocate a second name on retry.
Preserve unfinished files on error. Commit state 10 only after all
receipts are durable, then release staging.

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
credentials and share keys from the journal. Create both diagnostic
tables when initializing a volume.

## Consequences and compatibility

- Both plain and encrypted volumes are valid v1 layouts. Existing supported
  plain volumes remain usable without a credential or migration. An encrypted
  volume must be protected from its first write; an existing plain volume may
  only become encrypted through an explicit, verified migration. A matching
  `user_version = 1` in a development database confers no support. Refuse incompatible state
  unchanged. No probing, migration or converter is required for development
  or prerelease volumes.
- The independent `migrate` workflow imports supported, stopped Resilio Sync
  state into a new volume. Its source mapping is outside this format.
- Before freezing v1, align the SQL for the additional records and verify
  the byte encodings, resource limits and positive and negative fixtures
  using the [protection checks](../development.md#local-protection-checks)
  in both directions. After a stable release, incompatible field semantics require
  a new version of the affected format even if the SQL layout stays the same.
- A matching header alone cannot establish safe interchange. Use separate
  volumes until the deployed builds pass the [handoff checklist](../development.md#handoff-checklist).
  Run the [storage checks](../development.md#verify-local-storage) with
  disposable data.

### Feature negotiation and reference evolution

- Use SQLite `user_version` for the overall schema. New protected volumes
  store `required_features` in encrypted `settings` as a JSON array of
  distinct, versioned feature names. The baseline is `[]`. Treat absence in
  the original draft as the baseline without backfilling it on open. Reject
  malformed lists and unknown requirements before normal writes, cleanup,
  recovery or object collection. Both readers currently support only the
  baseline. Preserve unknown optional settings and fields on updates.
- A writer must commit a new requirement together with the first state
  that depends on it. Where files are involved, publish the requirement
  with the migration progress marker before exposing any new references.
  Remove a requirement only after verifying that no dependent state remains.
  For example, a snapshot checkpoint or PQ authorization history requires
  a reader that understands its retention and verification rules, even if
  no table changes. Installing a newer binary alone never changes a share's
  protocol. Keep the two implementations' feature names and fixtures identical.
- The canonical `object_refs.data` dictionary containing only `parts` is
  implicitly v1. Keep these bytes unchanged. A future encoding must carry
  an explicit integer `version` and require its own feature. Assign new
  purpose numbers without reusing old ones and migrate the SQL constraint
  explicitly. Reject unknown versions, purposes or fields in this closed
  record before reclaiming any generation. The v1 decoder allows at most
  65,535 parts per mapping under its 262,144-node budget. Apply smaller
  per-operation limits when staging content.
- Dispatch advanced records by `(protocol, version)`. Reserve `descriptor`,
  `share_id`, `keypairs`, `device_credential`, `acl_tip`, `cutoffs` and
  `reservations` for non-legacy state. Reject those fields in legacy v1.
  Verify the local identity and distinguish pending invitations from enrolled
  records with certificates and signed ACLs before opening folders.
- Apply job defaults only to missing fields. An omitted `ttl` means 259200
  seconds. An explicit zero stays zero. Never recompute `expiration` on
  load. Reject invalid types and out-of-range values before job cleanup.
- The current protected component checks the implemented tables and columns,
  foreign keys, folder and job registrations, advanced enrollments and
  reference encoding. Opening it does not authenticate external file contents
  or implement the future tables and migration engine. Verify all referenced
  content before use and keep daemon activation gated on the remaining checks.

### Read-only preflight and handoff invariants

Both implementations follow the same order under the exclusive volume lock.

1. Check the database and recovery files before opening a writable connection.
   When neither WAL nor rollback journal exists, inspect the database using
   an immutable read-only connection. Otherwise copy the encrypted database
   and its WAL or rollback journal into a private temporary directory. Let
   SQLite recover that copy and rebuild its own shared-memory index. Check
   the resulting committed state, including requirements committed only to
   WAL. Opening the main file alone as immutable would miss those commits.
   Budget temporary space for the ciphertext and recovery work. On any error
   including insufficient space, stop without checkpointing, deleting or
   modifying the original database or its recovery files.
2. Validate feature requirements, registration roles and unique share IDs.
   Reserve `__master__` for the M-key service and `__job_` for transfer
   services. Check the structure of file and partial index records and
   match their byte paths even for disconnected folders. Verify signatures
   and authorization before using records. A pending member has a 20-byte
   invitation. A denied member has an empty invitation and no enrollment.
   Enrolled members cannot retain a pending invitation or denial. Only
   enrolled records can carry a revocation.
3. Apply identical job validation before persistence and on reload. Reject
   duplicate link parameters and numeric fields outside 0 through 2^63−1.
   Keep the three-day default, explicit zero and 365-day sender limit.
   Preserve optional fields at every nesting level. Match source records
   by `src_path`, file snapshots by `path` within that source, and deliveries
   by `dest_path`. Reject ambiguous matches. Array positions are unstable.
   Both encoders and readers enforce the 65,535-part ceiling, even when
   callers allow more.
4. Only after successful preflight may a writer reopen the original and
   perform recovery. Test refusal after abrupt exit in both journal modes
   by comparing every original file and its bytes. Test accepted optional
   fields through restart, a settings update and handoff in both directions.

### Stable-volume upgrades

- Starting with the first official stable release, each newer stable release
  must open a volume from the immediately preceding stable release in place
  (with the same mounts, protection mode and any required credentials). This covers features released as
  non-experimental. Preserve device and share identities, registrations,
  permissions and revocations, snapshot history and checkpoints, and resumable
  transfers, including verified pieces. Do not require users to rejoin shares
  or re-download data that is already verified. Existing shares keep their
  behavior unless the user explicitly opts into a new share format or feature
  that changes it. A share protocol migration is a separate operation.
- When a later ADR adds required tables or records, use an explicit, repeatable
  migration under the exclusive volume lock, after authenticating and
  validating the known source format. Do not rerun new-volume initialization
  on existing state. Commit related database changes and their completion
  marker together. If a migration also touches files, record durable progress
  and keep the prior complete state until the new state is durable. After an
  interruption either implementation must be able to retry or resume without
  data loss. Finish migration and validation before starting normal sync.
- Use the applicable format or record version for incompatible changes even
  if the SQL schema is unchanged. Do not promise downgrade: an older daemon
  that cannot safely interpret the upgraded state must reject it without writes.
- Before release, test with disposable volumes created by both implementations
  of the preceding stable release. Upgrade with each new implementation,
  interrupt and resume with the other, verify preserved state and that existing
  shares still sync, and verify Python-to-Rust and Rust-to-Python handoffs after
  upgrade. Check that an older daemon refuses unsupported state without
  changing it.
