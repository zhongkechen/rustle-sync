# SPDX-License-Identifier: MPL-2.0

"""Peer identity generation shared by the daemon and direct client."""

from secrets import token_bytes


def generate_peer_id() -> bytes:
    """Generate a 20-byte device ID with the standard transport prefix."""
    value = bytearray(token_bytes(20))
    value[0] = 0x20
    return bytes(value)
