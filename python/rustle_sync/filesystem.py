# SPDX-License-Identifier: MPL-2.0

"""Shared path validation and verified file installation."""

from contextlib import contextmanager, nullcontext
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys

from .posix_acl import apply_owner


MAX_PATH_DEPTH = 32


def safe_name(name):
    return isinstance(name, bytes) and bool(name) and name not in (b".", b"..") and all(
        x not in name for x in (b"/", b"\\", b"\0")
    )


def safe_path(path):
    """Normalize a relative share path into a validated tuple of byte components."""
    if isinstance(path, str):
        parts = tuple(os.fsencode(path).split(b"/"))
    elif isinstance(path, (bytes, bytearray)):
        parts = tuple(bytes(path).split(b"/"))
    else:
        parts = tuple(os.fsencode(part) if isinstance(part, str) else bytes(part) for part in path)
    if not 1 <= len(parts) <= MAX_PATH_DEPTH or any(not safe_name(part) for part in parts):
        raise ValueError("Invalid share path")
    return parts


def safe_symlink_target(target):
    """Validate the syntax of a relative symbolic link target."""
    return (
        isinstance(target, bytes) and 0 < len(target) <= 4096
        and not target.startswith(b"/") and b"\0" not in target and b"\\" not in target
    )


def _posix_mode(logical):
    records = logical.get(b"acl")
    if isinstance(records, list):
        posix = [
            record for record in records
            if isinstance(record, dict) and type(record.get(b"type")) is int and record[b"type"] == 0
        ]
        if len(posix) == 1:
            mode = posix[0].get(b"perm")
            if type(mode) is int and 0 <= mode <= 0o777:
                return mode
    return None


def manifest_mode(logical, default=None):
    """Prefer unambiguous POSIX mode bits in a verified manifest's ACL."""
    mode = _posix_mode(logical)
    return logical.get(b"perm", default) if mode is None else mode


def directory_mtime(logical):
    # Directory manifests can carry the modification time as the version timestamp.
    if b"mtime" not in logical and logical.get(b"type") == 2:
        return logical.get(b"time")
    return logical.get(b"mtime")


def validate_metadata(perm, mtime):
    """Check the representable wire ranges before metadata can affect the filesystem."""
    if perm is not None and (type(perm) is not int or not 0 <= perm <= 0xFFFFFFFF):
        raise ValueError("Invalid manifest permissions")
    if mtime is not None and (type(mtime) is not int or not 0 <= mtime < 2**63):
        raise ValueError("Invalid manifest modification time")


def link_destination(path, target):
    """Resolve the lexical target from the link parent without opening any entries."""
    if not safe_symlink_target(target):
        return None
    resolved = list(safe_path(path)[:-1])
    named_component = False
    for part in target.split(b"/"):
        if part in (b"", b"."):
            continue
        if part == b"..":
            # Only ascend the actual link parent; a named component can become
            # a symbolic link later and change the meaning of a following "..".
            if named_component or not resolved:
                return None
            resolved.pop()
        else:
            named_component = True
            resolved.append(part)
    return tuple(resolved) if len(resolved) <= MAX_PATH_DEPTH else None


def safe_share_symlink(root, path, target):
    """Resolve known link chains with no-follow parent walks and a bounded depth."""
    parts = safe_path(path)
    wanted = link_destination(parts, target)
    for _ in range(41):
        if wanted is None or len(wanted) > MAX_PATH_DEPTH:
            return False
        for index, name in enumerate(wanted):
            current = wanted[:index + 1]
            if current == parts:
                return False
            try:
                with open_directory(root, wanted[:index]) as directory:
                    status = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if stat.S_ISLNK(status.st_mode):
                        target = os.readlink(name, dir_fd=directory)
                        destination = link_destination(current, target)
                        if destination is None:
                            return False
                        wanted = destination + wanted[index + 1:]
                        break
                    if not stat.S_ISDIR(status.st_mode):
                        return True
            except FileNotFoundError:
                return True  # The known prefix of a dangling target is confined.
            except OSError:
                return False
        else:
            return True
    return False


def apply_metadata(target, *, perm=None, mtime=None, is_dir=False, owner=None, expected_identity=None):
    """Apply sanitized permissions and timestamps via a no-follow file descriptor."""
    validate_metadata(perm, mtime)
    if owner is None and perm is None and (mtime is None or mtime < 0):
        return
    target = Path(target).absolute()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if is_dir:
        flags |= os.O_DIRECTORY
    with open_directory(target.anchor, target.parts[1:-1]) as directory:
        fd = os.open(target.name, flags, dir_fd=directory)
        try:
            status = os.fstat(fd)
            if expected_identity is not None and (status.st_dev, status.st_ino) != expected_identity:
                raise OSError("Destination changed during metadata update")
            if not is_dir and not stat.S_ISREG(status.st_mode):
                raise ValueError("Destination must be a regular file")
            if owner is not None:
                apply_owner(fd, owner)
            if perm is not None:
                mode = perm & 0o777
                os.fchmod(fd, mode | 0o700 if is_dir else mode | 0o400)
            if mtime is not None and mtime >= 0:
                os.utime(fd, (mtime, mtime))
        finally:
            os.close(fd)


def ensure_directory(output, path, *, perm=None, mtime=None):
    """Safely create a validated directory inside `output` without following symlinks."""
    parts = safe_path(path)
    target = destination(Path(output), parts, create=True)
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise ValueError("Destination must be a directory")
    target.mkdir(exist_ok=True)
    apply_metadata(target, perm=perm, mtime=mtime, is_dir=True)
    return target


def remove_entry(output, path, *, is_dir=False, is_symlink=False):
    """Safely remove a regular file, symlink, or empty directory under `output` without following symlinks."""
    parts = safe_path(path)
    try:
        with open_directory(output, parts[:-1], create=False) as directory:
            name = parts[-1]
            try:
                status = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if is_symlink:
                if not stat.S_ISLNK(status.st_mode):
                    return False
                os.unlink(name, dir_fd=directory)
                return True
            if stat.S_ISLNK(status.st_mode):
                return False
            if is_dir:
                if not stat.S_ISDIR(status.st_mode):
                    return False
                try:
                    os.rmdir(name, dir_fd=directory)
                    return True
                except OSError:
                    return False
            if not stat.S_ISREG(status.st_mode):
                return False
            os.unlink(name, dir_fd=directory)
            return True
    except OSError:
        return False


def _exclusive_rename():
    """Return the platform's directory-relative no-replace rename, if present."""
    # Windows has no POSIX process-wide libc handle. Allow pure wire/path
    # helpers to import without loading a native filesystem implementation.
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        function, flag = getattr(libc, "renameatx_np", None), 0x00000004  # RENAME_EXCL
    else:
        function, flag = getattr(libc, "renameat2", None), 1  # RENAME_NOREPLACE
    if function is None:
        return None
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    function.restype = ctypes.c_int

    def rename(directory, source, target):
        if function(directory, os.fsencode(source), directory, os.fsencode(target), flag):
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), target)
    return rename


_EXCLUSIVE_RENAME = _exclusive_rename()
_RENAME_UNSUPPORTED = frozenset((errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EPERM))


NO_CLOBBER_UNSUPPORTED = "Destination volume cannot safely install a file without overwriting"


class NoClobberUnsupported(OSError):
    """Neither atomic no-replace operation is available for this file."""


def install_noclobber(directory, source, target):
    """Publish a staged regular file/symlink without overwriting any destination.

    Some volumes cannot hard-link regular files. Use an exclusive rename when
    available; if unsupported, a link is the only safe fallback. Leave the
    staged entry untouched on failure. Successful linking leaves staging for
    the caller's cleanup, just like the previous hard-link implementation.
    """
    if _EXCLUSIVE_RENAME is not None:
        try:
            _EXCLUSIVE_RENAME(directory, source, target)
            return
        except OSError as error:
            if error.errno not in _RENAME_UNSUPPORTED:
                raise
    try:
        os.link(source, target, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    except OSError as error:
        if error.errno in _RENAME_UNSUPPORTED | {errno.EPERM, errno.EMLINK}:
            raise NoClobberUnsupported(errno.ENOTSUP, NO_CLOBBER_UNSUPPORTED, target) from error
        raise


def write_symlink(output, path, target, *, before_replace=None):
    """Atomically create or replace a validated relative symbolic link without following symlinks."""
    parts = safe_path(path)
    if not safe_share_symlink(output, parts, target):
        raise ValueError("Symbolic link target must stay inside the share")
    out = destination(Path(output), parts)
    name = parts[-1]
    replacement = f".rustle-sync-{secrets.token_hex(12)}.tmp".encode("ascii")
    with open_directory(output, parts[:-1], create=True) as directory:
        os.symlink(target, replacement, dir_fd=directory)
        try:
            with before_replace(out) if before_replace is not None else nullcontext():
                try:
                    status = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    status = None
                if status is not None and stat.S_ISDIR(status.st_mode):
                    raise ValueError("Destination must not be a directory")
                if status is not None and stat.S_ISLNK(status.st_mode):
                    if os.readlink(name, dir_fd=directory) == target:
                        return out, False
                with open_directory(output, parts[:-1]) as current_directory:
                    if not os.path.samestat(os.fstat(current_directory), os.fstat(directory)):
                        raise OSError("Destination directory changed during symlink install")
                    if not safe_share_symlink(output, parts, target):
                        raise ValueError("Symbolic link target changed during installation")
                    if status is None:
                        install_noclobber(directory, replacement, name)
                    else:
                        os.replace(replacement, name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(replacement, dir_fd=directory)
            except FileNotFoundError:
                pass
    return out, True


def destination(output, path, *, create=False):
    if not path or any(not safe_name(part) for part in path):
        raise ValueError("Invalid destination path")
    out = output
    for part in path[:-1]:
        out = out / os.fsdecode(part)
        if out.is_symlink():
            raise ValueError("Destination parent is a symbolic link")
        if create:
            out.mkdir(exist_ok=True)
        elif out.exists() and not out.is_dir():
            raise ValueError("Destination parent must be a directory")
    return out / os.fsdecode(path[-1])


@contextmanager
def open_directory(root, parents, *, create=False, mode=0o777):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    directory = os.open(root, flags)
    try:
        for part in parents:
            if create:
                try:
                    os.mkdir(part, mode, dir_fd=directory)
                except FileExistsError:
                    pass
            next_directory = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        yield directory
    finally:
        os.close(directory)


@contextmanager
def open_source(root, path):
    if not path or any(not safe_name(part) for part in path):
        raise ValueError("Invalid source path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with open_directory(root, path[:-1]) as directory:
        fd = os.open(path[-1], flags, dir_fd=directory)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise ValueError("Expected a regular source file")
        with os.fdopen(fd, "rb") as file:
            yield file


def file_chunks(file):
    while chunk := file.read(256 * 1024):
        yield chunk


def install_chunks(output, path, chunks, *, before_replace=None, compare=False, mode=None,
                   perm=None, mtime=None, create_parents=True, owner=None):
    """Install verified chunks atomically and return the path, size and SHA-256."""
    out = destination(output, path)
    name = path[-1]
    size = 0
    digest = hashlib.sha256()
    replacement = f".rustle-sync-{secrets.token_hex(12)}.tmp"
    validate_metadata(perm, mtime)
    file_mode = mode
    if file_mode is None and perm is not None:
        # Allow the daemon to read, archive and rescan its installed file.
        file_mode = (perm & 0o777) | 0o400
    with open_directory(output, path[:-1], create=create_parents) as directory:
        fd = os.open(replacement, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as temp:
                for chunk in chunks:
                    temp.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                temp.flush()
                if owner is not None:
                    apply_owner(temp.fileno(), owner)
                if file_mode is not None:
                    os.fchmod(temp.fileno(), file_mode)
                if mtime is not None:
                    os.utime(temp.fileno(), (mtime, mtime))
                os.fsync(temp.fileno())
            with before_replace(out) if before_replace is not None else nullcontext():
                try:
                    status = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    status = None
                if status is not None and not stat.S_ISREG(status.st_mode):
                    raise ValueError("Destination must be a regular file")
                if compare and owner is None and status is not None and status.st_size == size:
                    existing = hashlib.sha256()
                    current = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
                    with os.fdopen(current, "rb") as file:
                        for chunk in file_chunks(file):
                            existing.update(chunk)
                    if existing.digest() == digest.digest():
                        apply_metadata(out, perm=perm, mtime=mtime)
                        return out, size, digest.hexdigest(), False
                with open_directory(output, path[:-1]) as current_directory:
                    if not os.path.samestat(os.fstat(current_directory), os.fstat(directory)):
                        raise OSError("Destination directory changed during transfer")
                    if status is None:
                        install_noclobber(directory, replacement, name)
                    else:
                        os.replace(replacement, name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(replacement, dir_fd=directory)
            except FileNotFoundError:
                pass
    return out, size, digest.hexdigest(), True


def write_file(output, path, data, *, perm=None, mtime=None, create_parents=True):
    out, _, _, changed = install_chunks(output, path, (data,), compare=True, perm=perm, mtime=mtime,
                                        create_parents=create_parents)
    return out, changed
