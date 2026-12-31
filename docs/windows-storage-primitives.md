# Windows storage primitives (development only)

English | [简体中文](windows-storage-primitives.zh-CN.md)

This is a first slice of [#113](https://github.com/zhongkechen/rustle-sync/issues/113).
It is **not** a Windows daemon, state-volume handoff certification, or a
supported Windows runtime. Do not open a real sync database with an
unfinished Windows port. Use disposable local NTFS test data.

## Lock file and private storage

Keep the [existing v1 layout](adr/0001-local-storage-format.md) and the
same `daemon.lock` filename. The Unix daemons now share their platform
lock helper; ordinary Unix `flock` remains interoperable. On Windows
both helpers open/create the terminal lock file without truncating,
refuse nonregular / reparse-point files, and allow other contenders to
open the original file while denying rename/delete sharing. Both take a
nonblocking exclusive `LockFileEx` lock from offset 0 over
`0xffffffffffffffff` bytes (Rust uses `File::try_lock`). The handle is
not inherited by child processes, and closing it releases ownership.
A contention error is not a reason to delete or recreate the lock file.

The future Windows daemon must establish a private user-owned state
directory (including its DACL), honor explicit storage and configuration
precedence, and protect all SQLite sidecars, caches and credentials before
using this helper. The helper does not validate parent traversal, set an ACL,
or implement SQLite, archive, key storage, or daemon handoff on Windows.
A network share is not accepted as an NTFS baseline by this test.

## Observed regular-file identities

The Windows prototype queries a *pinned file handle*, not a path string.
It refuses non-disk, directory, reparse-point, delete-pending or unstable
observations. It retains the full FILE_ID_INFO volume serial and 16-byte
file ID, size, last-write time and actual change time. Creation time
(`st_ctime` on some Windows Python versions) is not change time.

The two engines can project an observation into the existing v1
`[device, inode, size, mtime_ns, ctime_ns]` list only when all fields fit
losslessly: the file ID bytes are interpreted little-endian, volume and
file ID must be nonzero positive signed 64-bit integers, size must be a
nonnegative signed 64-bit integer, and each 100 ns time is converted to
signed Unix nanoseconds with checked range. No truncation, hashing,
drive-letter substitution, or invented timestamps. Wider identities are
reported as unrepresentable. A caller must treat absent or changed
observations as requiring verification, not as authorizing re-signing,
deletion or overwriting data.

## Root directory identity (second slice)

The root helper opens an absolute terminal directory for observation, requesting
FILE_LIST_DIRECTORY to enforce sharing (without actually enumerating), with
`OPEN_REPARSE_POINT`, `OPEN_NO_RECALL` and `BACKUP_SEMANTICS`, refusing
provider-managed, non-directory, delete-pending, unknown and reparse-point
observations. It obtains the local NTFS volume GUID from the same handle
(using `GetFinalPathNameByHandleW` with `VOLUME_NAME_GUID`), checks the filesystem
type, and reads the full FILE_ID_INFO identity twice. The lossless observation
token is lowercase `guid:16-hex-digit-volume-serial:32-hex-digit-file-id`
with the original 16 bytes in order. Zero identities are rejected; no
drive number, path, truncation or hash substitutes for native identity.

A caller can require exact equality with a previously registered token.
Missing or replaced roots fail closed, while a same-volume rename preserves
the observed identity after reopening. A handle remains pinned without delete
sharing until released. Do not log real local identity tokens. These are
local observations, not wire identifiers or a new v1 persistence field.

The caller still needs trusted ancestor traversal, exact registered
`.sync/ID` continuity, authenticated private state and a migration/persistence
design for wider fingerprints. A matching volume GUID and directory ID alone
do not prove share ownership or authorize scanning, deletion or replacement.
There is no Windows daemon integration yet. Physical volume remounts, drive
letter reassignment, cross-volume movement and stopped-volume daemon handoff
are not verified.

## Test the primitives

```powershell
rustup run stable rustc --edition=2021 --target x86_64-pc-windows-msvc e2e/platform/windows_storage_probe.rs -o "$env:TEMP/storage-probe.exe"
python e2e/platform/test_storage_primitives.py --rust-probe "$env:TEMP/storage-probe.exe"
```

Run in a temporary local NTFS directory. The standalone probe directly
compiles the product helper sources rather than pretending the full
Windows crate builds. It checks real independent-process contention
in both directions and within one implementation, release on clean
exit and forced termination, refusal of a directory and junction
substitution, active lock-file rename/delete denial, shared projection
vectors, and matching native file observations across edits and replacement.
The actual NTFS test may observe a wide identity: it compares the complete
raw identity and requires both platforms' projections to refuse it
consistently. On Unix the standalone runner explicitly skips the native
Windows observation case. The native root probe also tests same-volume rename, independent-process registration/reopen,
rename denial while pinned, replacement and junction refusal. Windows CI requires all eleven cases.
These results cannot be counted as sync, cross-OS interoperability or
state-volume compatibility.

## Foreign online-only content (policy slice for #535)

The Windows source prototype checks native file attributes and the reparse
tag with a metadata-only handle, before requesting content access. Both
opens use OPEN_NO_RECALL and OPEN_REPARSE_POINT; the data handle is
reopened at the trusted-parent path and its full observation must match
the metadata handle before reading. It retains read-only/no-write/delete sharing.
Both implementations refuse OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS,
PINNED and UNPINNED attributes or any CLOUD through CLOUD_F reparse tag.
We conservatively reject even hydrated cloud-tagged files and directories
(and the EA/RECALL_ON_OPEN bit overlap). Unknown reparse points are also
unsupported. A source becoming unavailable fails the read, not an empty
successful result. These classifications do not depend on a filename or
the Rustle `.rsls` marker suffix.

For the future scanner and selective-sync port, decline provider-managed
roots, subdirectories and entries; classify refusal as unavailable, retain
prior signed index entries and local files, do not emit tombstones, request
hydration, traverse an unavailable subtree, replace a foreign placeholder,
or evict it. An explicit supported local root must be validated before
enumeration. An ordinary metadata result does not certify ancestor/root
traversal, or distinguish a valid Rustle marker from an arbitrary file.
The source helper accepts only an already trusted parent and checks
availability again on its pinned data handle before each data read and
after the piece. No daemon traversal, provider-registration detection,
provider callback, dehydration/hydration race guarantee, actual index
integration or selective-sync support is asserted by this prototype.

The cross-language synthetic vectors cover Windows attribute bits and
all 16 CLOUD tags. The native probe uses disposable ordinary local files
and a directory junction to check actual metadata and safe refusal.
It does not register a cloud provider or simulate its behavior by
changing flags on a user's files. Real provider/root detection and
hydration/dehydration/rename/delete lifecycle acceptance (e.g. OneDrive)
remain necessary before enabling the Windows scanner.

### Local directory browsing

The read-only Windows browse foundation reuses the native NTFS identity
primitive for every ancestor. It refuses non-ordinary server paths and
junction/provider entries, and rejects short-name aliases when the native
normalized display spelling differs. It holds the opened directory handles,
validates the configured root and excluded directories by complete native
identity chains (including overlap in either direction), and enumerates
entries directly through the pinned directory handle. No child is followed.
Returns ordinary drive paths, current volume free bytes available to caller,
and read/add/traverse access observations without writing probe files. The
list is a point-in-time view, not authorization to install files or update
sync state. Child reparse/provider/invalid names are omitted from the
ordinary directory listing.

A future caller supplies the explicit configured browsing root; the fixed
local drive enumeration lets that caller select a drive when no restricted
root is configured. UNC syntax remains distinct but native network-share I/O
is explicitly unsupported, never attempted as a fallback. This does not
enable the full native daemon, adddir, persisted configuration, browser
workflow, signed-state writes, or real cross-host UNC acceptance. The
existing native storage probe tests both implementations with actual NTFS
folders, spaces/Unicode names, ACL-denied add access, fixed drive enumeration,
identity-restricted and excluded roots, junction exclusion, and rejects
unavailable UNC before network I/O. A second-drive contents test and 8.3
alias test can only be claimed when the runner provides those facilities.
