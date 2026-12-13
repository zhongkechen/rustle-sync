# SPDX-License-Identifier: MPL-2.0

"""Experimental ADR 0001 volume-key envelope; not a database encryption backend."""

from dataclasses import dataclass, field
from hmac import compare_digest
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"RSLSVK\x00\x01"
SUITE = 1
_PREFIX_SIZE = 26
_SLOT_SIZE = 61
_LABEL = b"rustle-sync/storage-v1/"


def _derive(key: bytes, volume_id: bytes, label: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=32,
                salt=volume_id, info=_LABEL + label).derive(key)


def _key_size(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("Expected a 32-byte key")


@dataclass(frozen=True)
class VolumeKey:
    volume_id: bytes
    secret: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.volume_id, bytes) or len(self.volume_id) != 16:
            raise ValueError("Expected a 16-byte volume ID")
        _key_size(self.secret)

    @classmethod
    def generate(cls) -> "VolumeKey":
        return cls(os.urandom(16), os.urandom(32))

    def database_key(self) -> bytes:
        return _derive(self.secret, self.volume_id, b"database")

    def files_key(self) -> bytes:
        return _derive(self.secret, self.volume_id, b"files")

    def wrap(self, primary: bytes, recovery: bytes | None = None) -> bytes:
        """Produce a new envelope with fresh nonces; never writes it to disk."""
        _key_size(primary)
        if recovery is not None:
            _key_size(recovery)
            if compare_digest(primary, recovery):
                raise ValueError("Recovery and primary keys must be distinct")
        credentials = [primary] if recovery is None else [primary, recovery]
        prefix = MAGIC + bytes((SUITE, len(credentials))) + self.volume_id
        slots = []
        for slot, credential in enumerate(credentials, start=1):
            label = bytes((slot,))
            nonce = os.urandom(12)
            aes = AESGCM(_derive(credential, self.volume_id, b"wrap/" + label))
            slots.append(label + nonce + aes.encrypt(nonce, self.secret, prefix + label))
        return prefix + b"".join(slots)

    @classmethod
    def unlock(cls, encoded: bytes, credential: bytes, *, recovery: bool = False) -> "VolumeKey":
        _key_size(credential)
        if len(encoded) < _PREFIX_SIZE or encoded[:8] != MAGIC or encoded[8] != SUITE:
            raise ValueError("Unsupported volume key header")
        count = encoded[9]
        if count not in (1, 2) or len(encoded) != _PREFIX_SIZE + count * _SLOT_SIZE:
            raise ValueError("Invalid volume key header length")
        for index in range(count):
            if encoded[_PREFIX_SIZE + index * _SLOT_SIZE] != index + 1:
                raise ValueError("Invalid volume key slot")
        if recovery and count != 2:
            raise ValueError("Volume key recovery slot is absent")
        volume_id = encoded[10:_PREFIX_SIZE]
        offset = _PREFIX_SIZE + int(recovery) * _SLOT_SIZE
        label = encoded[offset:offset + 1]
        nonce = encoded[offset + 1:offset + 13]
        aes = AESGCM(_derive(credential, volume_id, b"wrap/" + label))
        try:
            key = aes.decrypt(nonce, encoded[offset + 13:offset + _SLOT_SIZE],
                              encoded[:_PREFIX_SIZE] + label)
        except InvalidTag:
            raise ValueError("Could not authenticate volume key") from None
        return cls(volume_id, key)
