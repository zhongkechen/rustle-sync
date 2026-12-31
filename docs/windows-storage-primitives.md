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

Before enabling a Windows scan, a subsequent patch must establish a
stable volume GUID, full root ID and exact registered `.sync/ID`
continuity independent of the drive letter; reject absent/replaced
roots and unknown IDs; and define persistence for unrepresentable full
file IDs without aliasing existing signed records. A serial number alone
is not an authenticated volume identity. The present probe deliberately
does not write fingerprints or enable automatic root revalidation
on Windows. The platform's directory, symlink and reparse semantics,
metadata, staging and handle-based writes remain separate work.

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
Windows observation case. The Windows CI job requires all seven cases.
These results cannot be counted as sync, cross-OS interoperability or
state-volume compatibility.
