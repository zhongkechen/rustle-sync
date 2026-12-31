# Rust Windows recursive notification backend

English | [简体中文](windows-rust-notifications.zh-CN.md)

This is the Rust counterpart to the Windows Python notification preparation
in #519 and a step toward #555 / #115. It does not make the complete Rust
daemon executable on Windows; the storage, native file operations, peer
transport, packaging and full shared E2E work remain separate.

The Windows implementation in `rust/src/daemon/watch/windows.rs` plugs into
the existing `daemon/watch.rs` interface. It opens roots on fixed NTFS
drives with directory-list/read-attribute access, allowing other readers,
writers and rename/delete sharing. It rejects a final reparse point, checks
the opened file/volume identity, and periodically reopens the registered name
to detect loss or replacement.

One DWORD-aligned 64 KiB buffer and overlapped recursive
`ReadDirectoryChangesW` operation are owned by the scanning thread for each
active root (at most 128; excess roots continue periodic reconciliation).
Every completed read is rearmed before handing out a root-level scan hint.
The scheduler coalesces roots, preserves rule changes in
`.sync/IgnoreList` and `.sync/StreamsList`, and filters known
`.sync/Archive` and `.rustle-sync-*` internal activity. Zero-length,
overflow and malformed/incomplete notifications request reconciliation.
A lost watch invalidates the pending read and uses bounded exponential
backoff (200 ms–5 s); successful reopening requests another scan, since
the kernel cannot replay registration gaps. Removing a root or dropping
the watcher cancels and drains pending operations before freeing any memory
or handles.

These are **only scan hints**. Root-handle identity here is a notification
recovery aid, not the persisted synchronization identity. Do not infer
a deletion, authorize a replacement root, or bypass the scanner's safety
checks based on a watcher event. The first backend supports fixed,
drive-letter NTFS paths; UNC/device namespaces, network/removable providers,
ancestor reparse points and sleep/wake remain integration acceptance topics.
Periodic scans remain necessary.

The parser tests run in the usual Rust test suite. The native Windows CI
compiles the exact production module independently because the full Windows
daemon is not yet buildable: there is no stub implementation. Run the same
white-box tests on an x64 Windows host with the stable MSVC toolchain,
on an actual NTFS volume:

```powershell
rustup run stable-x86_64-pc-windows-msvc rustc --edition=2021 --test rust/src/daemon/watch/windows.rs -o "$env:TEMP/rustle-watch-tests.exe"
& "$env:TEMP/rustle-watch-tests.exe" --test-threads=1
```

These tests cover two real independent NTFS roots, recursive events,
non-ASCII names, atomic saves, attributes, renames, deletions, rule edits,
recovery and subsequent notifications following root replacement,
kernel notification overflow with an intentionally small test buffer,
and repeated pending-read cancellation with process handle-count checks.
Malformed record chains are checked separately from actual notifications.
Full native daemon scanning, persistence, interoperation and physical volume
remount/sleep/wake require subsequent acceptance.
