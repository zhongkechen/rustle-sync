# SPDX-License-Identifier: MPL-2.0
"""Proposed, inactive opt-in mapping for user-owned NTFS named data streams.

Names are bytes in the existing protocol. The strict ASCII subset below is
reversible and does not synthesize ordinary paths or Windows stream syntax.
"""

NATIVE_PREFIX = b"rustle.user."
WIRE_PREFIX = b"user.rustle.ntfs."
MAX_SUFFIX = 96
MAX_STREAM_VALUE = 65536


def _suffix(name, prefix):
    if not isinstance(name, bytes) or not name.startswith(prefix):
        return None
    suffix = name[len(prefix):]
    alpha_numeric = b"abcdefghijklmnopqrstuvwxyz0123456789"
    if (not 1 <= len(suffix) <= MAX_SUFFIX
            or suffix[0] not in alpha_numeric or suffix[-1] not in alpha_numeric
            or any(byte not in alpha_numeric + b"._-" for byte in suffix)):
        return None
    return suffix


def stream_to_attribute(name):
    """Convert one canonical NTFS stream name, excluding the colon/type."""
    suffix = _suffix(name, NATIVE_PREFIX)
    return WIRE_PREFIX + suffix if suffix is not None else None


def attribute_to_stream(name):
    """Convert one selected wire attribute; never return a complete path."""
    suffix = _suffix(name, WIRE_PREFIX)
    return NATIVE_PREFIX + suffix if suffix is not None else None


def stream_record_to_attribute(record):
    """Validate one exact FindFirstStreamW/FindNextStreamW name record."""
    if not isinstance(record, bytes) or not record.startswith(b":") or not record.endswith(b":$DATA"):
        return None
    return stream_to_attribute(record[1:-len(b":$DATA")])


def transferable_size(size):
    """The existing nonempty xattr value limit; False never implies absence."""
    return type(size) is int and 1 <= size <= MAX_STREAM_VALUE
