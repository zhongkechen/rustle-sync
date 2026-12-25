# SPDX-License-Identifier: MPL-2.0
"""Bounded v1 protected-object codec. Not wired into daemon sidecar paths."""

import os
from enum import IntEnum
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .volume_key import VolumeKey, _derive

CHUNK = 1 << 20
MAGIC = b"RSLSOF\x00\x01"
HEADER_SIZE = 81
MAX_EXTENT = 1 << 36
MAX_REFERENCE_PARTS = 65535  # Four nodes per part, plus the list itself.


class Purpose(IntEnum):
    PARTIAL = 1
    ARCHIVE = 2
    DEVICE_LINK = 3
    TRANSFER = 4


def _length(header: bytes) -> int:
    return int.from_bytes(header[-8:], "big")


def _tag(aead: AESGCM, header: bytes, volume_id: bytes, index: int, data: bytes, *, decrypt=False):
    nonce = index.to_bytes(12, "big")
    aad = volume_id + header + nonce
    if decrypt:
        try:
            return aead.decrypt(nonce, data, aad)
        except InvalidTag:
            raise ValueError("Protected object authentication failed") from None
    return aead.encrypt(nonce, data, aad)


def _cipher(key: VolumeKey, header: bytes) -> AESGCM:
    return AESGCM(_derive(key.files_key(), key.volume_id, b"immutable-object/" + header))


def _read(source: BinaryIO, size: int) -> bytes:
    # A binary file may legally return a short read before EOF.
    output = bytearray()
    while len(output) < size:
        chunk = source.read(size - len(output))
        if not chunk:
            raise ValueError("Truncated protected object input")
        output.extend(chunk)
    return bytes(output)


def _write(output: BinaryIO, data: bytes):
    if output.write(data) != len(data):
        raise OSError("Short protected object write")


def seal(source: BinaryIO, output: BinaryIO, key: VolumeKey,
         purpose: Purpose, object_id: bytes, length: int):
    """Write one immutable generation to an uncommitted ciphertext file.

    A retry must start a fresh generation. The caller must fsync and publish
    its reference only after successful completion. Never reopen a generation
    for writing or derive the opaque object ID from a plaintext path.
    """
    if not isinstance(purpose, Purpose) or len(object_id) != 32 or not 0 <= length <= MAX_EXTENT:
        raise ValueError("Invalid protected object metadata")
    header = (MAGIC + bytes([purpose]) + object_id + os.urandom(32) + length.to_bytes(8, "big"))
    aead = _cipher(key, header)
    _write(output, header)
    _write(output, _tag(aead, header, key.volume_id, 0, b""))
    index = 1
    remaining = length
    while remaining:
        chunk = _read(source, min(CHUNK, remaining))
        _write(output, _tag(aead, header, key.volume_id, index, chunk))
        index += 1
        remaining -= len(chunk)
    if source.read(1):
        raise ValueError("Protected object source exceeds expected extent")
    return header[41:73]


def open_object(source: BinaryIO, output: BinaryIO, key: VolumeKey,
                purpose: Purpose, object_id: bytes, generation: bytes, expected_length: int):
    """Verify and decrypt to an uncommitted, private destination temporary file.

    Supply the expected extent from the owning reference, not the file header.
    Do not install or serve this output until the entire call succeeds.
    """
    header = _read(source, HEADER_SIZE)
    if (not isinstance(purpose, Purpose) or header[:8] != MAGIC or header[8] != purpose
            or header[9:41] != object_id or header[41:73] != generation or _length(header) > MAX_EXTENT):
        raise ValueError("Invalid protected object header")
    if type(expected_length) is not int or _length(header) != expected_length:
        raise ValueError("Protected object extent differs from its reference")
    aead = _cipher(key, header)
    _tag(aead, header, key.volume_id, 0, _read(source, 16), decrypt=True)
    index = 1
    left = _length(header)
    while left:
        size = min(left, CHUNK)
        ciphertext = _read(source, size + 16)
        _write(output, _tag(aead, header, key.volume_id, index, ciphertext, decrypt=True))
        index += 1
        left -= size
    if source.read(1):
        raise ValueError("Trailing encrypted object data")


def seal_durable(source, directory, key, purpose, object_id, length):
    """Publish a ciphertext generation durably before committing a reference.

    An error after publication can leave unreferenced ciphertext. It must not
    remove an old generation or make it eligible for pruning.
    """
    from secrets import token_hex

    # Pin the trusted store directory before creating any temporary file.
    # All subsequent path operations are relative to the opened descriptor.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(directory, flags)
    try:
        name = ".sealed-" + token_hex(16)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=root)
        try:
            with os.fdopen(fd, "wb") as stage:
                generation = seal(source, stage, key, purpose, object_id, length)
                stage.flush()
                os.fsync(stage.fileno())
            target = object_id.hex()
            try:
                os.mkdir(target, mode=0o700, dir_fd=root)
            except FileExistsError:
                pass
            parent = os.open(target, flags, dir_fd=root)
            try:
                os.link(name, generation.hex(), src_dir_fd=root, dst_dir_fd=parent,
                        follow_symlinks=False)
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            os.unlink(name, dir_fd=root)
        os.fsync(root)
        return generation
    finally:
        os.close(root)


def encode_parts(parts, max_parts: int) -> bytes:
    """Encode the ordered v1 object_refs.parts column; this does not open files."""
    from .codec import encode

    if not 0 < len(parts) <= min(max_parts, MAX_REFERENCE_PARTS):
        raise ValueError("Invalid protected object part count")
    for object_id, generation, length in parts:
        if (type(object_id) is not bytes or len(object_id) != 32
                or type(generation) is not bytes or len(generation) != 32
                or type(length) is not int or not 0 <= length <= MAX_EXTENT
                or (length == 0 and len(parts) != 1)):
            raise ValueError("Invalid protected object reference")
    return encode([list(part) for part in parts])


def decode_parts(raw: bytes, max_parts: int):
    """Validate a bounded reference list before returning any of its records."""
    from .codec import decode

    if max_parts < 1 or len(raw) > 90 * min(max_parts, MAX_REFERENCE_PARTS) + 2:
        raise ValueError("Protected object reference list exceeds its limit")
    value = decode(raw)
    if not isinstance(value, list) or any(not isinstance(part, list) or len(part) != 3 for part in value):
        raise ValueError("Invalid protected object reference list")
    if encode_parts(value, max_parts) != raw:
        raise ValueError("Noncanonical protected object reference list")
    return [tuple(part) for part in value]


def encode_reference_record(parts, max_parts: int) -> bytes:
    """Encode the canonical object_refs.data dictionary."""
    return b"d5:parts" + encode_parts(parts, max_parts) + b"e"


def decode_reference_record(raw: bytes, max_parts: int):
    """Decode only the defined fields and preserve the caller's extent budget."""
    if not raw.startswith(b"d5:parts") or not raw.endswith(b"e"):
        raise ValueError("Invalid protected object reference record")
    if max_parts < 1 or len(raw) > 90 * min(max_parts, MAX_REFERENCE_PARTS) + 11:
        raise ValueError("Protected object reference record exceeds its limit")
    return decode_parts(raw[8:-1], max_parts)


def _bounded_parts(record, max_parts, max_bytes):
    parts = decode_reference_record(record, max_parts)
    if sum(length for _, _, length in parts) > max_bytes:
        raise ValueError("Protected object total exceeds its limit")
    return parts


def _read_referenced(objects, output, key, purpose, parts):
    from stat import S_ISREG

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    root = os.open(objects, directory_flags)
    try:
        for object_id, generation, length in parts:
            parent = os.open(object_id.hex(), directory_flags, dir_fd=root)
            try:
                fd = os.open(generation.hex(), leaf_flags, dir_fd=parent)
                with os.fdopen(fd, "rb") as source:
                    if not S_ISREG(os.fstat(source.fileno()).st_mode):
                        raise ValueError("Protected generation is not a regular file")
                    open_object(source, output, key, purpose, object_id, generation, length)
            finally:
                os.close(parent)
    finally:
        os.close(root)


class _Discard:
    def write(self, data):
        return len(data)


def verify_referenced(objects, key, purpose, record, *, max_parts, max_bytes):
    """Authenticate every referenced extent without staging any plaintext.

    The caller holds the volume lock and supplies an already validated owner
    reference and object store. This verifies bytes only, not ownership or
    eligibility for collection; it never modifies the object store.
    """
    parts = _bounded_parts(record, max_parts, max_bytes)
    _read_referenced(objects, _Discard(), key, purpose, parts)


def stage_referenced(
        objects, destination_directory, key, purpose, record, *, max_parts, max_bytes):
    """Return a private, rewound file only after authenticating every extent.

    Hold the volume lock and pass an already trusted object store and destination
    directory. The temporary plaintext belongs in the destination, never the store.
    """
    from tempfile import TemporaryFile

    parts = _bounded_parts(record, max_parts, max_bytes)
    output = TemporaryFile(mode="w+b", dir=destination_directory)
    try:
        _read_referenced(objects, output, key, purpose, parts)
        output.seek(0)
        return output
    except BaseException:
        output.close()
        raise
