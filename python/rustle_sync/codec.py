# SPDX-License-Identifier: MPL-2.0

"""Bencode and byte-level primitives for standard shares."""

import hashlib
import struct


def sha(data):
    return hashlib.sha1(data).digest()


def sha256(data):
    return hashlib.sha256(data).digest()


def uint(data):
    return int.from_bytes(data, "big")


def pack(value):
    return struct.pack("!I", value)


def rolling_checksum(data):
    lo = sum(data) + 31 * len(data)
    hi = sum((len(data) - i) * (byte + 31) for i, byte in enumerate(data))
    return pack(((hi & 0xffff) << 16) | (lo & 0xffff))


def number(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def encode(value):
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, bytes):
        return b"%d:" % len(value) + value
    if isinstance(value, list):
        return b"l" + b"".join(map(encode, value)) + b"e"
    return b"d" + b"".join(encode(key) + encode(value[key]) for key in sorted(value)) + b"e"


def decode_prefix(data):
    def parse(pos, depth=0):
        if pos >= len(data) or depth > 32:
            raise ValueError("Incomplete or deeply nested bencode value")
        tag = data[pos:pos + 1]
        if tag == b"i":
            end = data.index(b"e", pos + 1)
            return int(data[pos + 1:end]), end + 1
        if tag in (b"l", b"d"):
            seq = []
            pos += 1
            while data[pos:pos + 1] != b"e":
                value, pos = parse(pos, depth + 1)
                seq.append(value)
            if tag == b"l":
                return seq, pos + 1
            keys = seq[::2]
            if len(seq) % 2 or any(not isinstance(key, bytes) for key in keys):
                raise ValueError("Invalid bencode dictionary")
            if len(set(keys)) != len(keys):
                raise ValueError("Duplicate bencode dictionary key")
            return dict(zip(keys, seq[1::2])), pos + 1
        if not tag.isdigit():
            raise ValueError("Invalid bencode tag")
        delimiter = data.index(b":", pos, pos + 12)
        size = int(data[pos:delimiter])
        end = delimiter + 1 + size
        if size < 0 or end > len(data):
            raise ValueError("Incomplete bencode byte string")
        return data[delimiter + 1:end], end

    return parse(0)


def decode(data):
    value, end = decode_prefix(data)
    if end != len(data):
        raise ValueError("Trailing bencode bytes")
    return value


def frame(value):
    raw = encode(value)
    return pack(len(raw)) + raw
