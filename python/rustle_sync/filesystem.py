# SPDX-License-Identifier: MPL-2.0

"""Shared path validation and verified file installation."""

from contextlib import contextmanager, nullcontext
import hashlib
import os
from pathlib import Path
import secrets
import stat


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
    """Validate that a symlink target is a non-empty relative path without NUL bytes."""
    return isinstance(target, bytes) and bool(target) and not target.startswith(b"/") and b"\0" not in target


def validate_metadata(perm, mtime):
    """Check the representable wire ranges before metadata can affect the filesystem."""
    if perm is not None and (type(perm) is not int or not 0 <= perm <= 0xFFFFFFFF):
        raise ValueError("Invalid manifest permissions")
    if mtime is not None and (type(mtime) is not int or not 0 <= mtime < 2**63):
        raise ValueError("Invalid manifest modification time")


def apply_metadata(target, *, perm=None, mtime=None, is_dir=False):
    """Apply sanitized POSIX permission bits and modification time without following symlinks."""
    validate_metadata(perm, mtime)
    if perm is not None:
        os.chmod(target, (perm & 0o777) | (0o700 if is_dir else 0o400))
    if mtime is not None and mtime >= 0:
        os.utime(target, (mtime, mtime), follow_symlinks=False)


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


def write_symlink(output, path, target, *, before_replace=None):
    """Atomically create or replace a validated relative symbolic link without following symlinks."""
    parts = safe_path(path)
    if not safe_symlink_target(target):
        raise ValueError("Symbolic link target must be a relative path without NUL bytes")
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
def open_directory(root, parents, *, create=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    directory = os.open(root, flags)
    try:
        for part in parents:
            if create:
                try:
                    os.mkdir(part, dir_fd=directory)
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


def install_chunks(output, path, chunks, *, before_replace=None, compare=False, mode=None, perm=None, mtime=None):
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
    with open_directory(output, path[:-1], create=True) as directory:
        fd = os.open(replacement, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as temp:
                for chunk in chunks:
                    temp.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                temp.flush()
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
                if compare and status is not None and status.st_size == size:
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
                    os.replace(replacement, name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(replacement, dir_fd=directory)
            except FileNotFoundError:
                pass
    return out, size, digest.hexdigest(), True


def write_file(output, path, data, *, perm=None, mtime=None):
    out, _, _, changed = install_chunks(output, path, (data,), compare=True, perm=perm, mtime=mtime)
    return out, changed
