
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
