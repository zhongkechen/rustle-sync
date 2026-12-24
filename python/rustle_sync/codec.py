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


MAX_DECODED_NODES = 256 * 1024


def decode_prefix(data, *, max_nodes=MAX_DECODED_NODES, strict_numbers=False):
    nodes = max_nodes

    def parse(pos, depth=0):
        nonlocal nodes
        if pos >= len(data) or depth > 32:
            raise ValueError("Incomplete or deeply nested bencode value")
        nodes -= 1
        if nodes < 0:
            raise ValueError("Bencode node limit exceeded")
        tag = data[pos:pos + 1]
        if tag == b"i":
            end = data.index(b"e", pos + 1)
            token = data[pos + 1:end]
            value = int(token)
            if strict_numbers and (token != str(value).encode("ascii")
                                   or not -(1 << 63) <= value < 1 << 63):
                raise ValueError("Invalid bencode integer")
            return value, end + 1
        if tag == b"l":
            items = []
            pos += 1
            while data[pos:pos + 1] != b"e":
                item, pos = parse(pos, depth + 1)
                items.append(item)
            return items, pos + 1
        if tag == b"d":
            fields = {}
            pos += 1
            while data[pos:pos + 1] != b"e":
                key, pos = parse(pos, depth + 1)
                if not isinstance(key, bytes) or key in fields:
                    raise ValueError("Invalid or duplicate bencode dictionary key")
                fields[key], pos = parse(pos, depth + 1)
            return fields, pos + 1
        if not tag.isdigit():
            raise ValueError("Invalid bencode tag")
        delimiter = data.index(b":", pos, pos + 12)
        token = data[pos:delimiter]
        size = int(token)
        if strict_numbers and token != str(size).encode("ascii"):
            raise ValueError("Invalid bencode byte string length")
        end = delimiter + 1 + size
        if size < 0 or end > len(data):
            raise ValueError("Incomplete bencode byte string")
        return data[delimiter + 1:end], end

    return parse(0)


def decode(data, *, strict_numbers=False):
    value, end = decode_prefix(data, strict_numbers=strict_numbers)
    if end != len(data):
        raise ValueError("Trailing bencode bytes")
    return value


def frame(value):
    raw = encode(value)
    return pack(len(raw)) + raw
