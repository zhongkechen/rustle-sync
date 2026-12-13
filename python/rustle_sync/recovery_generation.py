# SPDX-License-Identifier: MPL-2.0
"""Read the selected offline v5 recovery index without trusting its content."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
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
    with _recovery_directory(share_root) as (recovery, directory):
        with _regular_file("CURRENT", recovery) as selector:
            generation = _generation(_read_bounded(selector, 65))
        with _regular_file("index", directory(generation, recovery)) as index:
            return generation, _read_bounded(index, max_index_bytes)


@contextmanager
def _recovery_directory(share_root: Path):
    with ExitStack() as stack:
        def directory(name, parent=None):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        root = directory(share_root)
        yield directory("Recovery", directory(".sync", root)), directory


@contextmanager
def _regular_file(name, parent):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Recovery entry is not a regular file")
        yield stream


def _read_bounded(stream, maximum):
    data = bytearray()
    while block := stream.read(min(65536, maximum + 1 - len(data))):
        data.extend(block)
        if len(data) > maximum:
            raise ValueError("Recovery entry exceeds its size limit")
    return bytes(data)


def verify_ciphertext_block(share_root: Path, length: int, digest: bytes) -> None:
    """Verify a block against a reference authenticated by the caller.

    A local match proves only ciphertext length and digest. It does not
    authenticate an index, decrypt or install data, or establish that a
    generation is complete. Future consumers must reverify on use.
    """
    if type(length) is not int or not 0 <= length < 1 << 63:
        raise ValueError("Invalid recovery block length")
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("Invalid recovery block digest")
    with _recovery_directory(share_root) as (recovery, directory):
        with _regular_file(digest.hex(), directory("blocks", recovery)) as stream:
            _verify_ciphertext_stream(stream, length, digest)


def _verify_ciphertext_stream(stream, length, digest):
    actual = sha256()
    remaining = length
    while remaining:
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            raise ValueError("Recovery block length mismatch")
        actual.update(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise ValueError("Recovery block length mismatch")
    if actual.digest() != digest:
        raise ValueError("Recovery block digest mismatch")
