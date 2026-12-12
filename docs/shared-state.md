# Shared daemon state (implementation contract)

This describes the target format. It is not a promise that existing releases
can open each other's state. The acceptance command is:

```sh
RUSTLE_SYNC_EXPERIMENTAL_PYTHON_STATE=1 python e2e/state_handoff.py --python /path/to/python-venv/bin/rustle-sync \
  --rust /path/to/rust/target/debug/rustle-sync
```

The draft preview must only be used with disposable test volumes. It is opt-in
on Rust and currently supports standard shares; advanced shares, linked
devices, transfer jobs and existing native Rust volumes still need explicit
support. This flag is not a migration command.

## Goal

The same storage directory and mounted share paths can alternate owners
between the Python and Rust daemons. Stop the old daemon, then start the
other one against the same volume. Do not export/import, reset device
identity, rejoin shares, or copy data between volumes on each switch. The
runtime continues to use native Python or native Rust; neither launches the
other. Both use the existing exclusive `daemon.lock` before opening or changing
state. Concurrent writers are not supported.

## One source of truth

Use a versioned SQLite database for structured state, plus a specified
content layout for large payloads. Adopt the Python database's signed file
entry representation where possible: raw bencoded `entry` and `info`
BLOBs, and relative paths represented as slash-delimited byte segments,
not lossy Unicode. Validate signatures against the share authorization
before using records; never re-sign imported entries to make them parse.

- Persist one logical device ID, settings, pause state, and stable local
  registration IDs. A local registration ID is not the network share ID.
  Keep both: Python currently uses an opaque local numeric ID, while Rust
  uses a hex-encoded protocol share ID for standard shares. Do not change
  IDs at handoff or use the share secret as an ID.
- Persist signed versions, deleted versions (tombstones), selection and
  exclusions, and observed filesystem fingerprints. A fingerprint is local
  cache information, not a version. Version the record; Python's five-item
  tuple and Rust's eight-item tuple are not interchangeable. A missing or
  changed fingerprint permits safe revalidation, not recreation of a
  tombstone or publication of a formerly remote file.
- Persist an advanced share's authority, signed ACL, invitation/denial and
  revocation state, and private identity in a structured common record.
  Preserve roles and verify signed permissions after reopening. Do not
  silently omit unsupported shares or grant broader access on import.
- Use one namespace and filename encoding for piece payloads, keyed by
  local registration and signed file version. Publish references only
  after atoms of file data are durably stored. Revalidate the content
  against signed piece hashes before reuse. Preserve ciphertext-only
  replicas, including their indexes; never replace them by a plaintext scan.
- Keep one archive catalog with raw-byte relative names. Keep the archived
  files in the share's existing `.sync/Archive` layout. Import both legacy
  catalog representations; preserve digests, stored paths, archive IDs,
  modes and restore/retention semantics.
- Normalize persisted transfer jobs (including stages and predecessors)
  and linked-device state. Discovery caches and metrics may be rebuilt;
  share credentials, security decisions, and file/version history may not.

## Versioning and first upgrade

An existing implementation-specific volume may be upgraded once to the
shared schema. Detect the legacy database under the common lock. Import
into a staged destination, validate it, leave the original recoverable,
and activate atomically. Refuse to start if two conflicting legacy stores
are present, the schema is newer than the binary, or validation fails.
Do not silently start with empty folders when existing state is recognized.
After activation neither implementation should create its old store on
start or write a second authoritative copy. Operations that persist folder
metadata and its indexes must commit consistently; crashes must not
overwrite archive bytes or resurrect deleted files.

## Verification

Run the independent on-disk contract for each implementation (no process
handoff). The tests read SQLite in read-only mode and verify the byte paths,
archive fingerprints and hash-checked pieces against the fixture payloads.

```sh
RUSTLE_SYNC_EXPERIMENTAL_PYTHON_STATE=1 python e2e/state_files.py \
  --python /path/to/python-venv/bin/rustle-sync \
  --rust /path/to/rust/target/debug/rustle-sync
```

- Both Python → Rust → Python and Rust → Python → Rust on newly created
  volumes. Assert equal device IDs and registration IDs, preserved state,
  and continued sync with a separate peer (including delete and recreate).
- Repeat with upgraded volumes from both old formats, a failed/conflicting
  upgrade, an unsupported future version, and lock contention across both
  implementations.
- Cover selective sync, archived version restoration, a resumed transfer,
  advanced ownership/denial/revocation, an offline ciphertext replica,
  and one-time job recovery across handoff, in both directions.
