# Windows notification foundation

English | [简体中文](windows-notifications.zh-CN.md)

This is a Python-only preparation step for issue #115. Windows daemon
synchronization and the Rust watcher are **not** enabled by this change.

The standalone `windows_watch.py` primitive opens a share root as a directory,
requests recursive `ReadDirectoryChangesW` notifications with one overlapped
read, and turns changes into root-scoped rescan hints. It keeps a directory
handle and its volume/file identity. The scheduler polls completed reads,
rearms before requesting a scan, and also checks that the root path still
names the same directory. Root disappearance or replacement invalidates the
watch; reopening uses bounded backoff (0.2–5 seconds) and issues a new rescan
hint. Initial registration likewise requests a scan **after** arming to cover
the registration window. Lost, malformed, or overflowing notifications request
a full rescan. The scheduler coalesces hints for the same root and suppresses
known internal temporary/archive activity while retaining rule-file changes.

A notification is **not** evidence that a file was deleted. Before integrating
this with live daemon scanning, both implementations must apply the shared
root identity and no-false-deletion rules when the drive or share is missing,
unavailable or replaced. The watcher's handle identity is for notification
recovery only, not a persisted synchronization identity or proof of safe
directory traversal. The initial target is local NTFS. UNC paths, reparse
points in ancestor paths, other filesystems, removable drives, sleep/wake and
high-volume real overflow behavior remain for native integration acceptance.
No platform selector or default runtime behavior changes yet.

Tests for parser boundaries, internal filtering and the scheduler run on
supported hosts. The scheduler's test double only exercises its retry/control
flow. Native Windows CI explicitly exercises real recursive notifications,
non-ASCII names, rename, rule edits, cancellation and replacement-root
recovery. To run these tests on Windows x64 from the checkout (no Windows daemon
or package installation required):

```powershell
python -m unittest discover -s python/tests -p test_windows_watch.py -v
```

The remaining work is a Rust counterpart, safe integration with the Windows
filesystem/storage port, real end-to-end scans and polling fallback acceptance
in both daemons, including independent shares, overflow, sleep/wake, pause,
removal and remount.
