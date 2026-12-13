# SPDX-License-Identifier: MPL-2.0
"""Internal v5 object primitives. No authority to publish a snapshot is implied."""

import hashlib
import os
import secrets
import threading
from enum import Enum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_PIECE = 1 << 20
_TAG_SIZE = 16
_LIMIT = (1 << 64) - 1
_DOMAIN = b"rustle-sync/v5/"


class ObjectKind(Enum):
    METADATA = b"metadata"
    CONTENT = b"content"


def _bytes32(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("expected a 32-byte value")
    return value


def _derive(secret: bytes, share: bytes, label: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=share, info=label).derive(secret)


def replica_membership(read_secret: bytes, share_id: bytes) -> bytes:
    """Derive T from R; never use T as a content or signing key."""
    return _derive(_bytes32(read_secret), _bytes32(share_id), _DOMAIN + b"replica")


def _cipher(secret: bytes, share: bytes, kind: ObjectKind, version: bytes) -> AESGCM:
    label = _DOMAIN + b"object/" + kind.value + b"\0" + version
    return AESGCM(_derive(secret, share, label))


def _parameters(
    share: bytes, kind: ObjectKind, version: bytes, index: int, length: int
) -> tuple[bytes, bytes]:
    if type(index) is not int or not 0 <= index < _LIMIT:
        raise ValueError("invalid object piece position")
    if type(length) is not int or not 0 <= length <= MAX_PIECE:
        raise ValueError("invalid object piece length")
    offset = index.to_bytes(8, "big")
    aad = (
        _DOMAIN + b"piece\0" + share + kind.value + b"\0" + version
        + offset + length.to_bytes(4, "big")
    )
    return b"\0" * 4 + offset, aad


class ObjectSealer:
    """Seal consecutive pieces of one fresh version; never resume encryption.

    Restarting uses a new random version. Reuse already verified ciphertext
    rather than resealing a piece at a previously used position. The caller
    must still authorize the inventory with the writer's signing keys.
    """

    def __init__(self, read_secret: bytes, share_id: bytes, kind: ObjectKind):
        self._share = _bytes32(share_id)
        self._kind = kind
        self._version = secrets.token_bytes(32)
        self._cipher = _cipher(_bytes32(read_secret), self._share, kind, self._version)
        self._next = 0
        self._owner_pid = os.getpid()
        self._lock = threading.Lock()

    @property
    def version(self) -> bytes:
        return self._version

    def seal_next(self, plaintext: bytes) -> bytes:
        # A fork would copy the key and next nonce, so only the creating
        # process can use this sealer. Check before touching the inherited lock.
        if os.getpid() != self._owner_pid:
            raise ValueError("encrypted object sealer belongs to another process")
        with self._lock:
            nonce, aad = _parameters(
                self._share, self._kind, self._version, self._next, len(plaintext)
            )
            # A provider failure poisons the version rather than permitting retries
            # at the same index or silently creating a gap.
            self._next += 1
            try:
                return self._cipher.encrypt(nonce, plaintext, aad)
            except Exception:
                self._next = _LIMIT
                raise

    def __copy__(self):
        raise TypeError("encrypted object sealers cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("encrypted object sealers cannot be copied")


def verify_ciphertext(ciphertext: bytes, length: int, digest: bytes) -> None:
    """Check a public reference from an independently verified inventory."""
    if type(length) is not int or not 0 <= length <= MAX_PIECE:
        raise ValueError("invalid object piece length")
    if len(ciphertext) != length + _TAG_SIZE:
        raise ValueError("wrong encrypted object length")
    if hashlib.sha256(ciphertext).digest() != _bytes32(digest):
        raise ValueError("wrong encrypted object digest")


def open_piece(
    read_secret: bytes, share_id: bytes, kind: ObjectKind, version: bytes,
    index: int, length: int, ciphertext: bytes, digest: bytes,
) -> bytes:
    """Verify an inventory reference and authenticate a piece before returning it."""
    share = _bytes32(share_id)
    version = _bytes32(version)
    verify_ciphertext(ciphertext, length, digest)
    nonce, aad = _parameters(share, kind, version, index, length)
    try:
        return _cipher(_bytes32(read_secret), share, kind, version).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise ValueError("encrypted object authentication failed") from None
