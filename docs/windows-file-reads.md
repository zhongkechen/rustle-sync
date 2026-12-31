# Windows bounded piece reads (development only)

English | [简体中文](windows-file-reads.zh-CN.md)

This is a first, read-only slice of [#112](https://github.com/zhongkechen/rustle-sync/issues/112),
stacked on the [storage handle primitives](windows-storage-primitives.md).
It is not a Windows daemon or native synchronization support.

Both source helpers use an existing, read-only regular file, refuse the final
reparse point, and maintain a private handle with read-only sharing
(`FILE_SHARE_READ`, no write/delete sharing). The v1 storage prototype's full
native handle observation is pinned before reading. Each positioned piece
read is bounded to 1 byte through 2 MiB, is within the
observed size, reads exactly the declared length, and verifies the raw file
observation again afterwards. Rust uses `FileExt::seek_read`; Python serializes
SetFilePointerEx and exact ReadFile calls on its private handle. Both refuse a
sharing/lock violation as a busy outcome rather than reporting an absent
file. Retry is left to a future scheduler; these helpers do not hide failures
with automatic retries. No source bytes, metadata, files or index rows
are overwritten.

A future caller must establish trusted parent-directory / root traversal,
match the raw observation to an authorized signed version, verify piece
hashes before publication or reuse, and treat an unavailable source as
unknown rather than a deletion. The native source prototype is not
connected to live daemon, CLI, archive, placeholder or decryption paths.
Destination staging, no-clobber installation and safe replacement with
concurrent editors, precise error handling, and verified resume remain open.

The [native storage probe](windows-storage-primitives.md#test-the-primitives)
now also runs two actual Windows cases under NTFS: nonmonotonic exact
positioned reads and range refusals, and real exclusive editor handle
contention. Both engines refuse while the editor owns the file; after
release, an explicit retry verifies exact original bytes. While each
source holds its read handle, an external write or rename/replacement is
denied and the original and candidate files remain unchanged. After
release, a fixture replacement works. This tests OS sharing behavior,
not a product installation primitive. No Windows sync or resumability
claim is made.
