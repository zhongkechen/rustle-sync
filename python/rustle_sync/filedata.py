# SPDX-License-Identifier: MPL-2.0

"""Read and verify file data a piece at a time."""

import os

from .codec import rolling_checksum, sha


PIECE_SIZE = 32768


def file_fingerprint(status):
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns


def piece_length(size):
    length = PIECE_SIZE
    while length < 2097152 and length < size // 1024:
        length *= 2
    return length


def piece_metadata(read_at, size, length, *, hash_fn=sha):
    hashes = bytearray()
    checksums = bytearray()
    for offset in range(0, size, length):
        amount = min(length, size - offset)
        data = read_at(offset, amount)
        if len(data) != amount:
            raise OSError("File changed during piece hashing")
        hashes.extend(hash_fn(data))
        checksums.extend(rolling_checksum(data))
    return {b"length": size, b"piece length": length, b"pieces": bytes(hashes), b"rp": bytes(checksums)}


class FileSource:
    """A pinned file descriptor for one signed version."""

    def __init__(self, file, expected=None):
        self.file = file
        self.fingerprint = file_fingerprint(os.fstat(file.fileno()))
        if expected is not None and self.fingerprint != expected:
            raise OSError("File changed before transfer")
        self.size = self.fingerprint[2]

    def read_at(self, offset, size):
        data = os.pread(self.file.fileno(), size, offset)
        if len(data) != size or file_fingerprint(os.fstat(self.file.fileno())) != self.fingerprint:
            raise OSError("File changed during transfer")
        return data

    def metadata(self, *, hash_fn=sha):
        return piece_metadata(self.read_at, self.size, piece_length(self.size), hash_fn=hash_fn)
