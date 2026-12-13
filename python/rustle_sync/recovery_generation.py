# SPDX-License-Identifier: MPL-2.0
"""Read the selected offline v5 recovery index without trusting its content."""

from contextlib import ExitStack
from pathlib import Path
import os
import re
import stat


def _generation(selector: bytes) -> str:
    if re.fullmatch(rb"[0-9a-f]{64}\n", selector) is None:
        raise ValueError("Invalid recovery selector")
    return selector[:-1].decode("ascii")


def selected_index(share_root: Path, max_index_bytes: int) -> tuple[str, bytes]:
    """Return opaque index bytes; this does not authenticate or restore a snapshot.

    Read the selector once from a stopped replica. Never inspect other
    generations when the selected one is missing or invalid.
    """
    if not 0 <= max_index_bytes < (1 << 63) - 1:
        raise ValueError("Invalid recovery index limit")
    with ExitStack() as stack:
        def directory(name, parent=None):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                         dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        def file(name, parent, maximum):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("Recovery entry is not a regular file")
                data = bytearray()
                while block := stream.read(min(65536, maximum + 1 - len(data))):
                    data.extend(block)
                    if len(data) > maximum:
                        raise ValueError("Recovery entry exceeds its size limit")
                return bytes(data)

        root = directory(share_root)
        recovery = directory("Recovery", directory(".sync", root))
        generation = _generation(file("CURRENT", recovery, 65))
        return generation, file("index", directory(generation, recovery), max_index_bytes)
