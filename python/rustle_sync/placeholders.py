# SPDX-License-Identifier: MPL-2.0

"""Local, non-executable shortcuts for files not retained by selective sync."""
from contextlib import suppress
import os
import secrets
import stat

from .filesystem import install_noclobber, open_directory, open_source

SUFFIX = b".rsls"
PREVIOUS_SUFFIX = b".rustlelink"
HEADER = (
    b"Rustle Sync placeholder v1\n"
    b"The file is not on this device. Use Download in the Rustle Sync Web UI.\n"
)
HEX = frozenset(b"0123456789abcdef")


def read_marker(root, path):
    if not path[-1].endswith((SUFFIX, PREVIOUS_SUFFIX)):
        return None
    try:
        with open_source(root, path) as file:
            status = os.fstat(file.fileno())
            expected = len(HEADER) + 65
            if status.st_size != expected:
                return None
            data = file.read(expected + 1)
            if os.fstat(file.fileno()).st_ctime_ns != status.st_ctime_ns:
                return None
    except (OSError, ValueError):
        return None
    tag = data[len(HEADER):-1]
    if (len(data) == expected and data.startswith(HEADER) and data.endswith(b"\n")
            and set(tag) <= HEX):
        return tag, status
    return None


def create_marker(root, path, tag):
    """Publish a complete marker without replacing any existing directory entry."""
    try:
        with open_directory(root, path[:-1]) as directory:
            try:
                os.stat(path[-1], dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return
            temp = b".rustle-sync-" + secrets.token_hex(12).encode() + b".placeholder"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(temp, flags, 0o644, dir_fd=directory)
            try:
                with os.fdopen(fd, "wb") as file:
                    file.write(HEADER + tag + b"\n")
                install_noclobber(directory, temp, path[-1])
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=directory)
    except OSError:
        # A real file, missing/unwritable parent, or a filesystem/name limit must
        # never prevent the actual share from syncing.
        pass


def remove_marker(root, path, *tags):
    """Remove only an unchanged marker owned by this folder."""
    if not path[-1].endswith(SUFFIX):
        return False
    marker = read_marker(root, path)
    if marker is None or marker[0] not in tags:
        return False
    with suppress(OSError):
        with open_directory(root, path[:-1]) as directory:
            current = os.stat(path[-1], dir_fd=directory, follow_symlinks=False)
            previous = marker[1]
            if (stat.S_ISREG(current.st_mode)
                    and (current.st_dev, current.st_ino, current.st_ctime_ns) ==
                    (previous.st_dev, previous.st_ino, previous.st_ctime_ns)):
                os.unlink(path[-1], dir_fd=directory)
                return True
    return False


def marker_path(path):
    return (*path[:-1], path[-1] + SUFFIX)
