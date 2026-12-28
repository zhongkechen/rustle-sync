# SPDX-License-Identifier: MPL-2.0

"""Local archive snapshots, lookups, and retention for a standard share."""

from contextlib import ExitStack, suppress
import ctypes
import errno
import hashlib
import os
import re
import secrets
import stat
import sys
import time

from .codec import sha
from .filedata import FileSource, file_fingerprint, piece_length
from .filesystem import open_directory, open_source, safe_name
from .store import ArchivedFile
from .tree import is_sync_path


ARCHIVE = (b".sync", b"Archive")
DEFAULT_TTL = 30
DAY_NS = 86400 * 10**9
LEGACY_VERSION = re.compile(rb"([0-9]{19})-(.+)", re.DOTALL)
_CLONE_NOFOLLOW = 0x0001


def _darwin_clonefileat():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.clonefileat.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32,
    )
    libc.clonefileat.restype = ctypes.c_int
    return libc.clonefileat


_CLONEFILEAT = _darwin_clonefileat() if sys.platform == "darwin" else None


def _try_clone_file(src_dir_fd, src_name, dst_dir_fd, dst_name):
    """Best-effort APFS copy-on-write clone; returns True on success, False to fall back."""
    if _CLONEFILEAT is None:
        return False
    try:
        src_bytes = os.fsencode(src_name)
        dst_bytes = os.fsencode(dst_name)
        return _CLONEFILEAT(src_dir_fd, src_bytes, dst_dir_fd, dst_bytes, _CLONE_NOFOLLOW) == 0
    except OSError:
        return False


def retention_days(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**31:
        raise ValueError("sync_trash_ttl must be a nonnegative number of days")
    return value


def archive_digest(source, length, output=None, *, hash_fn=sha):
    pieces = bytearray()
    for offset in range(0, source.size, length):
        data = source.read_at(offset, min(source.size - offset, length))
        if output is not None:
            output.write(data)
        pieces.extend(hash_fn(data))
    return hash_fn(bytes(pieces))


class Archive:
    def __init__(self, store, folder, *, hash_fn=sha):
        self.store = store
        self.folder = folder
        self.hash_fn = hash_fn

    def add(self, root, path, expected, reason, info=None):
        """Copy a pinned live file before it is replaced or removed."""
        identifier = secrets.token_hex(16)
        temporary = b".rustle-sync-" + identifier.encode()
        with ExitStack() as resources:
            incoming = resources.enter_context(open_source(root, path))
            source = FileSource(incoming, expected)
            mode = stat.S_IMODE(os.fstat(incoming.fileno()).st_mode) & 0o777
            parents = path[:-1]
            try:
                directory = resources.enter_context(open_directory(root, (*ARCHIVE, *parents), create=True))
                name = path[-1]
            except NotADirectoryError:
                # A historical file can occupy a path that is now a directory.
                parents = (b".rustle-sync-versions",)
                directory = resources.enter_context(open_directory(root, (*ARCHIVE, *parents), create=True))
                name = identifier.encode()
            src_dir = resources.enter_context(open_directory(root, path[:-1]))
            cloned = _try_clone_file(src_dir, path[-1], directory, temporary)
            if cloned:
                fd = os.open(temporary, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            else:
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            try:
                length = info[b"piece length"] if info is not None else piece_length(source.size)
                if cloned:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "rb") as cloned_file:
                        cloned_source = FileSource(cloned_file, file_fingerprint(os.fstat(cloned_file.fileno())))
                        digest = archive_digest(cloned_source, length, None, hash_fn=self.hash_fn)
                        os.fsync(cloned_file.fileno())
                    if file_fingerprint(os.fstat(incoming.fileno())) != expected:
                        raise OSError("File changed during archiving")
                else:
                    with os.fdopen(fd, "wb") as output:
                        digest = archive_digest(source, length, output, hash_fn=self.hash_fn)
                        output.flush()
                        os.fsync(output.fileno())
                stem, suffix = os.path.splitext(name)
                for number in range(10000):
                    candidate = name if number == 0 else stem + f".{number}".encode() + suffix
                    if len(candidate) > 255:
                        candidate = identifier.encode()
                    try:
                        os.link(temporary, candidate, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                        break
                    except FileExistsError:
                        continue
                    except OSError as error:
                        if error.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EMLINK):
                            raise
                        candidate = temporary + b".version"
                        reserved = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
                        os.close(reserved)
                        try:
                            os.replace(temporary, candidate, src_dir_fd=directory, dst_dir_fd=directory)
                        except OSError:
                            os.unlink(candidate, dir_fd=directory)
                            raise
                        break
                else:
                    raise OSError("Could not allocate an archive filename")
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(temporary, dir_fd=directory)
            try:
                os.fsync(directory)
                status = os.stat(candidate, dir_fd=directory, follow_symlinks=False)
                item = ArchivedFile(identifier, path, (*parents, candidate), digest, time.time_ns(),
                                    mode, reason, file_fingerprint(status))
                self.store.put_archive(self.folder, root, item)
            except Exception:
                os.unlink(candidate, dir_fd=directory)
                raise
        return item

    def import_existing(self, root, known_paths):
        marker = f"archive-index:{self.folder}:{os.fsencode(root).hex()}"
        if self.store.setting(marker, False):
            return
        indexed = {item.stored for item in self.store.archives(self.folder, root)}
        try:
            with open_directory(root, ARCHIVE) as directory:
                for parent, dirs, names, _ in os.fwalk(b".", dir_fd=directory):
                    dirs[:] = sorted(name for name in dirs if safe_name(name) and not name.startswith(b".rustle-sync-"))
                    parts = tuple(parent[2:].split(b"/")) if parent != b"." else ()
                    for name in sorted(names):
                        stored = (*parts, name)
                        if stored in indexed or not is_sync_path(stored):
                            continue
                        match = LEGACY_VERSION.fullmatch(name)
                        path = stored
                        if match and 10**18 <= int(match[1]) <= time.time_ns() and stored not in known_paths:
                            original = (*parts, match[2])
                            if is_sync_path(original) and (original in known_paths or match[2] in names):
                                path = original
                        try:
                            with open_source(root, (*ARCHIVE, *stored)) as file:
                                source = FileSource(file)
                                mode = stat.S_IMODE(os.fstat(file.fileno()).st_mode) & 0o777
                                digest = archive_digest(source, piece_length(source.size), hash_fn=self.hash_fn)
                        except (OSError, ValueError):
                            continue
                        item = ArchivedFile(secrets.token_hex(16), path, stored, digest, time.time_ns(),
                                            mode, "legacy", source.fingerprint)
                        self.store.put_archive(self.folder, root, item)
        except FileNotFoundError:
            return
        self.store.set_setting(marker, True)

    @staticmethod
    def status(directory, name, item):
        status = os.stat(name, dir_fd=directory, follow_symlinks=False)
        return stat.S_ISREG(status.st_mode) and file_fingerprint(status) == item.stamp

    def list(self, root, **filters):
        for item in self.store.archives(self.folder, root, **filters):
            with suppress(OSError):
                with open_directory(root, (*ARCHIVE, *item.stored[:-1])) as directory:
                    if self.status(directory, item.stored[-1], item):
                        yield item

    def expire(self, root, before):
        for item in self.store.archives(self.folder, root, before=before):
            # Imported files predate managed retention and have no trusted
            # archival timestamp. Keep them even after indexing/restarting.
            if item.reason == "legacy":
                continue
            try:
                with open_directory(root, (*ARCHIVE, *item.stored[:-1])) as directory:
                    if not self.status(directory, item.stored[-1], item):
                        continue
                    os.unlink(item.stored[-1], dir_fd=directory)
            except FileNotFoundError:
                pass
            self.store.remove_archive(self.folder, root, item.id)
