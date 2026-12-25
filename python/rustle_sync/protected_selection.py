# SPDX-License-Identifier: MPL-2.0
"""ADR 0001 protected selection path encoding (not the live daemon codec)."""

from .tree import is_sync_path


def encode_selection_path(path: bytes) -> str:
    if not isinstance(path, bytes) or not is_sync_path(path.split(b"/")):
        raise ValueError("Invalid protected selection path")
    return path.hex()


def decode_selection_path(value: str) -> bytes:
    if (not isinstance(value, str) or not value or len(value) % 2
            or any(c not in "0123456789abcdef" for c in value)):
        raise ValueError("Invalid protected selection encoding")
    raw = bytes.fromhex(value)
    encode_selection_path(raw)
    return raw


def read_selection(config, field):
    values = config.get(field, [])
    if not isinstance(values, list):
        raise ValueError("Invalid protected selection array")
    return [decode_selection_path(value) for value in values]
