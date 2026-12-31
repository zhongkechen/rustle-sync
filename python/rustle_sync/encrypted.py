# SPDX-License-Identifier: MPL-2.0

"""Cryptographic primitives and manifest/content helpers for D/E/F encrypted shares."""

import base64
from hashlib import sha256
import struct
from secrets import compare_digest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .codec import decode, encode, sha
from .filesystem import safe_name, validate_metadata


_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_RHO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def keccak256(data: bytes) -> bytes:
    """Original Keccak-256 (0x01 domain separator, used by SyncSecret_v3 D/E/F keys)."""
    rate = 136
    state = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(0x01)
    rem = len(padded) % rate
    if rem:
        padded.extend(bytes(rate - rem))
    padded[-1] |= 0x80
    mask = _MASK64
    rho = _KECCAK_RHO
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(17):
            state[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        for rc in _KECCAK_RC:
            c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & mask) for x in range(5)]
            for x in range(5):
                dx = d[x]
                col = state[x]
                col[0] ^= dx
                col[1] ^= dx
                col[2] ^= dx
                col[3] ^= dx
                col[4] ^= dx
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                col = state[x]
                rx = rho[x]
                for y in range(5):
                    v = col[y]
                    r = rx[y]
                    b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & mask if r else v
            for x in range(5):
                bx = b[x]
                bx1 = b[(x + 1) % 5]
                bx2 = b[(x + 2) % 5]
                col = state[x]
                for y in range(5):
                    col[y] = bx[y] ^ ((~bx1[y]) & bx2[y])
            state[0][0] ^= rc
    return b"".join(state[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid PKCS#7 padded length")
    pad = data[-1]
    if not 1 <= pad <= block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad]


def aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def _b32_encode_nopad(raw: bytes) -> bytes:
    return base64.b32encode(raw).rstrip(b"=")


def _b32_decode_nopad(encoded: bytes) -> bytes:
    if not encoded or not encoded.isascii():
        raise ValueError("Invalid Base32 encrypted path component")
    pad = (-len(encoded)) % 8
    return base64.b32decode(encoded + b"=" * pad, casefold=False)


def encrypt_path(parts: tuple[bytes, ...] | list[bytes], enc_key: bytes) -> tuple[bytes, ...]:
    """Encrypt relative path components with chained AES-128-CBC + unpadded uppercase Base32."""
    if not parts:
        raise ValueError("Encrypted path must contain at least one component")
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    result = []
    first = parts[0]
    iv8 = sha(first + enc_key)[:8]
    ct = aes_cbc_encrypt(pkcs7_pad(first), enc_key, iv8 + bytes(8))
    result.append(_b32_encode_nopad(iv8 + ct))
    iv_state = ct[-16:]
    for part in parts[1:]:
        ct = aes_cbc_encrypt(pkcs7_pad(part), enc_key, iv_state)
        result.append(_b32_encode_nopad(ct))
        iv_state = ct[-16:]
    return tuple(result)


def decrypt_path(enc_parts: tuple[bytes, ...] | list[bytes], enc_key: bytes) -> tuple[bytes, ...]:
    """Decrypt chained Base32 path components and verify component IV and path safety."""
    if not enc_parts:
        raise ValueError("Encrypted path must contain at least one component")
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    raw0 = _b32_decode_nopad(enc_parts[0])
    if len(raw0) < 24 or (len(raw0) - 8) % 16 != 0:
        raise ValueError("Invalid encrypted root path component")
    iv8, ct0 = raw0[:8], raw0[8:]
    pt0 = pkcs7_unpad(aes_cbc_decrypt(ct0, enc_key, iv8 + bytes(8)))
    if not compare_digest(sha(pt0 + enc_key)[:8], iv8) or not safe_name(pt0):
        raise ValueError("Encrypted root path component failed verification")
    result = [pt0]
    iv_state = ct0[-16:]
    for comp in enc_parts[1:]:
        ct = _b32_decode_nopad(comp)
        if len(ct) < 16 or len(ct) % 16 != 0:
            raise ValueError("Invalid encrypted child path component")
        pt = pkcs7_unpad(aes_cbc_decrypt(ct, enc_key, iv_state))
        if not safe_name(pt):
            raise ValueError("Decrypted path component is unsafe")
        result.append(pt)
        iv_state = ct[-16:]
    return tuple(result)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if not a:
        return b""
    n = len(a)
    return (int.from_bytes(a, "little") ^ int.from_bytes(b[:n], "little")).to_bytes(n, "little")


def crypt_piece_slice(
    data: bytes, enc_key: bytes, pt_hash: bytes, piece_offset: int, inner_offset: int = 0,
) -> bytes:
    """Encrypt or decrypt a slice `[inner_offset, inner_offset + len(data))` of one AES-128-CTR piece."""
    if not data:
        return b""
    if len(enc_key) != 16 or len(pt_hash) != 20 or (piece_offset & 0xF) != 0 or inner_offset < 0:
        raise ValueError("Invalid encrypted piece parameters")
    nonce = sha(enc_key + pt_hash + struct.pack("<Q", piece_offset))[:16]
    nonce_lo = int.from_bytes(nonce[:8], "little")
    nonce_hi = nonce[8:16]
    first_block = inner_offset // 16
    skip = inner_offset % 16
    end_block = (inner_offset + len(data) + 15) // 16
    counters = b"".join(
        ((nonce_lo ^ (piece_offset + 16 * j)) & _MASK64).to_bytes(8, "little") + nonce_hi
        for j in range(first_block, end_block)
    )
    aes = Cipher(algorithms.AES(enc_key), modes.ECB()).encryptor()
    keystream = aes.update(counters) + aes.finalize()
    return _xor_bytes(data, keystream[skip:skip + len(data)])


def crypt_piece(data: bytes, enc_key: bytes, pt_hash: bytes, piece_offset: int) -> bytes:
    """Encrypt or decrypt a full piece starting at `piece_offset`."""
    return crypt_piece_slice(data, enc_key, pt_hash, piece_offset, 0)


def encrypted_meta_hash(info: dict) -> bytes:
    """Compute the 20-byte encrypted-share metadata key `SHA1(encode({b'info': info}))`."""
    return sha(encode({b"info": info}))


def encrypt_piece_metadata(read_at, size: int, length: int, enc_key: bytes) -> dict:
    """Hash and encrypt plaintext pieces, returning `{epieces, length, piece length, pieces}`."""
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    pt_hashes = bytearray()
    ct_hashes = bytearray()
    for offset in range(0, size, length):
        amount = min(length, size - offset)
        pt = read_at(offset, amount)
        if len(pt) != amount:
            raise OSError("File changed during encrypted piece hashing")
        pt_hash = sha(pt)
        ct = crypt_piece(pt, enc_key, pt_hash, offset)
        pt_hashes.extend(pt_hash)
        ct_hashes.extend(sha(ct))
    padded = pkcs7_pad(bytes(pt_hashes))
    iv16 = sha(padded + enc_key)[:16]
    epieces = iv16 + aes_cbc_encrypt(padded, enc_key, iv16)
    return {
        b"epieces": epieces,
        b"length": size,
        b"piece length": length,
        b"pieces": bytes(ct_hashes),
    }


def decrypt_epieces(info: dict, enc_key: bytes) -> bytes:
    """Decrypt and authenticate `info[b'epieces']`, returning concatenated 20-byte plaintext piece SHA-1s."""
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    epieces = info.get(b"epieces")
    if not isinstance(epieces, bytes) or len(epieces) < 32 or (len(epieces) - 16) % 16 != 0:
        raise ValueError("Invalid encrypted piece metadata (epieces)")
    iv16, ct = epieces[:16], epieces[16:]
    padded = aes_cbc_decrypt(ct, enc_key, iv16)
    if not compare_digest(sha(padded + enc_key)[:16], iv16):
        raise ValueError("Encrypted piece metadata (epieces) failed authentication")
    pt_pieces = pkcs7_unpad(padded)
    if len(pt_pieces) != len(info[b"pieces"]):
        raise ValueError("Decrypted piece hash count does not match ciphertext piece count")
    return pt_pieces


def decrypt_file_data(ct_data: bytes, info: dict, enc_key: bytes) -> bytes:
    """Decrypt a full ciphertext buffer against `info`, verifying every plaintext piece hash."""
    pt_pieces = decrypt_epieces(info, enc_key)
    piece_len = info[b"piece length"]
    out = bytearray()
    for index, offset in enumerate(range(0, len(ct_data), piece_len)):
        ct_piece = ct_data[offset:offset + piece_len]
        pt_hash = pt_pieces[20 * index:20 * (index + 1)]
        pt_piece = crypt_piece(ct_piece, enc_key, pt_hash, offset)
        if not compare_digest(sha(pt_piece), pt_hash):
            raise ValueError("Decrypted piece hash mismatch")
        out.extend(pt_piece)
    return bytes(out)


def encrypt_file_data(pt_data: bytes, info: dict, enc_key: bytes) -> bytes:
    """Encrypt a full plaintext buffer using `info` (containing `epieces`) and verify ciphertext hashes."""
    pt_pieces = decrypt_epieces(info, enc_key)
    piece_len = info[b"piece length"]
    ct_pieces = info[b"pieces"]
    out = bytearray()
    for index, offset in enumerate(range(0, len(pt_data), piece_len)):
        pt_piece = pt_data[offset:offset + piece_len]
        pt_hash = pt_pieces[20 * index:20 * (index + 1)]
        if not compare_digest(sha(pt_piece), pt_hash):
            raise OSError("Plaintext data changed before encrypted transfer")
        ct_piece = crypt_piece(pt_piece, enc_key, pt_hash, offset)
        if not compare_digest(sha(ct_piece), ct_pieces[20 * index:20 * (index + 1)]):
            raise ValueError("Encrypted piece hash mismatch")
        out.extend(ct_piece)
    return bytes(out)


class EncryptedFileSource:
    """Streaming AES-128-CTR encrypting view over a plaintext `FileSource` or `bytes`."""

    def __init__(self, source, enc_key: bytes, info: dict):
        self.source = source
        self.enc_key = enc_key
        self.info = info
        self.size = info[b"length"]
        self.piece_length = info[b"piece length"]
        self.pt_pieces = decrypt_epieces(info, enc_key)

    def read_at(self, offset: int, size: int) -> bytes:
        if size <= 0:
            return b""
        if offset < 0 or offset + size > self.size:
            raise ValueError("Encrypted read lies outside file bounds")
        if hasattr(self.source, "read_at"):
            plain = self.source.read_at(offset, size)
        else:
            plain = self.source[offset:offset + size]
        if len(plain) != size:
            raise OSError("File changed during encrypted transfer")
        out = bytearray()
        pos = 0
        while pos < size:
            abs_off = offset + pos
            piece_index = abs_off // self.piece_length
            piece_off = piece_index * self.piece_length
            in_piece = abs_off - piece_off
            take = min(size - pos, self.piece_length - in_piece)
            pt_hash = self.pt_pieces[20 * piece_index:20 * (piece_index + 1)]
            out.extend(crypt_piece_slice(plain[pos:pos + take], self.enc_key, pt_hash, piece_off, in_piece))
            pos += take
        return bytes(out)


def encrypt_epart(inner: dict, entry_time: int, enc_key: bytes) -> bytes:
    """Encode and encrypt an `epart` inner metadata dictionary."""
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    raw = encode(inner)
    iv8 = sha(raw + struct.pack("<I", entry_time & 0xFFFFFFFF) + enc_key)[:8]
    return iv8 + aes_cbc_encrypt(pkcs7_pad(raw), enc_key, iv8 + bytes(8))


def decrypt_epart(epart: bytes, entry_time: int, enc_key: bytes) -> dict:
    """Decrypt and authenticate an `epart` inner metadata dictionary."""
    if len(enc_key) != 16:
        raise ValueError("Expected a 16-byte AES-128 encryption key")
    if not isinstance(epart, bytes) or len(epart) < 24 or (len(epart) - 8) % 16 != 0:
        raise ValueError("Invalid encrypted manifest epart")
    iv8, ct = epart[:8], epart[8:]
    raw = pkcs7_unpad(aes_cbc_decrypt(ct, enc_key, iv8 + bytes(8)))
    expected_iv = sha(raw + struct.pack("<I", entry_time & 0xFFFFFFFF) + enc_key)[:8]
    if not compare_digest(expected_iv, iv8):
        raise ValueError("Encrypted manifest epart failed verification")
    inner = decode(raw)
    if not isinstance(inner, dict):
        raise ValueError("Expected bencode dictionary inside epart")
    return inner


def ciphertext_stream_path(wire_path):
    """Opaque storage location for a type-5 payload on a ciphertext-only F peer.

    A wire attribute path is a child of a regular file, so it cannot be
    materialized at the wire path itself. Hash only the already encrypted path.
    """
    return (b".sync", b"EncryptedStreams", sha256(encode(list(wire_path))).hexdigest().encode("ascii"))


def encrypt_manifest_main(plain_main: dict, enc_key: bytes) -> dict:
    """Convert a logical plaintext `main` manifest into its wire encrypted `main` form."""
    entry_type = plain_main[b"type"]
    if entry_type not in (1, 2, 3, 5):
        raise ValueError(f"Unsupported manifest entry type {entry_type!r}")
    inner = {b"type": entry_type}
    if b"write_times" in plain_main:
        inner[b"write_times"] = plain_main[b"write_times"]
    if entry_type in (1, 2, 3) and b"acl" in plain_main:
        inner[b"acl"] = plain_main[b"acl"]
    if entry_type == 1:
        if b"mtime" in plain_main:
            inner[b"mtime"] = plain_main[b"mtime"]
        if b"perm" in plain_main:
            inner[b"perm"] = plain_main[b"perm"]
    elif entry_type == 2:
        if b"perm" in plain_main:
            inner[b"perm"] = plain_main[b"perm"]
    elif entry_type == 3:
        inner[b"link"] = plain_main[b"link"]
    epart = encrypt_epart(inner, plain_main[b"time"], enc_key)

    outer = {
        b"epart": epart,
        b"otime": plain_main[b"otime"],
        b"owner": plain_main[b"owner"],
        b"path": list(encrypt_path(plain_main[b"path"], enc_key)),
        b"state": plain_main[b"state"],
        b"time": plain_main[b"time"],
    }
    if entry_type == 1:
        size = plain_main.get(b"size", 0)
        outer[b"type"] = 1
        outer[b"perm"] = 0o644
        outer[b"size"] = size
        if size > 0:
            outer[b"hash"] = plain_main[b"hash"]
            outer[b"npieces"] = plain_main[b"npieces"]
    elif entry_type == 2:
        outer[b"type"] = 2
        outer[b"perm"] = 0o644
    elif entry_type == 3:
        outer[b"type"] = 1
        outer[b"perm"] = 0o644
        outer[b"size"] = 0
    elif entry_type == 5:
        outer[b"type"] = 5
        outer[b"size"] = plain_main[b"size"]
        if plain_main[b"size"] > 0:
            outer[b"hash"] = plain_main[b"hash"]
            outer[b"npieces"] = plain_main[b"npieces"]
    return outer


def decrypt_manifest_main(wire_main: dict, enc_key: bytes) -> dict:
    """Decode an encrypted wire `main` manifest into its logical plaintext representation."""
    if b"epart" not in wire_main:
        raise ValueError("Encrypted share manifest is missing epart")
    plain_path = list(decrypt_path(wire_main[b"path"], enc_key))
    inner = decrypt_epart(wire_main[b"epart"], wire_main[b"time"], enc_key)
    validate_metadata(inner.get(b"perm"), inner.get(b"mtime"))
    real_type = inner.get(b"type")
    outer_type = wire_main[b"type"]
    if real_type in (1, 3) and outer_type != 1:
        raise ValueError("Encrypted manifest outer type disagrees with epart type")
    if real_type in (2, 5) and outer_type != real_type:
        raise ValueError("Encrypted manifest outer type disagrees with epart type")
    if real_type not in (1, 2, 3, 5):
        raise ValueError(f"Unsupported decrypted manifest type {real_type!r}")

    plain = {
        b"path": plain_path,
        b"type": real_type,
        b"state": wire_main[b"state"],
        b"time": wire_main[b"time"],
        b"otime": wire_main.get(b"otime", 0),
        b"owner": wire_main[b"owner"],
    }
    if b"write_times" in inner:
        plain[b"write_times"] = inner[b"write_times"]
    if real_type in (1, 2, 3) and b"acl" in inner:
        plain[b"acl"] = inner[b"acl"]
    if real_type == 1:
        plain[b"size"] = wire_main.get(b"size", 0)
        if b"mtime" in inner:
            plain[b"mtime"] = inner[b"mtime"]
        if b"perm" in inner:
            plain[b"perm"] = inner[b"perm"]
        if plain[b"size"] > 0:
            plain[b"hash"] = wire_main[b"hash"]
            plain[b"npieces"] = wire_main[b"npieces"]
    elif real_type == 2:
        if b"perm" in inner:
            plain[b"perm"] = inner[b"perm"]
        if b"mtime" in inner:
            plain[b"mtime"] = inner[b"mtime"]
    elif real_type == 3:
        if not isinstance(inner.get(b"link"), bytes):
            raise ValueError("Encrypted symlink epart is missing link target")
        plain[b"link"] = inner[b"link"]
    elif real_type == 5:
        plain[b"size"] = wire_main.get(b"size", 0)
        if plain[b"size"] > 0:
            plain[b"hash"] = wire_main[b"hash"]
            plain[b"npieces"] = wire_main[b"npieces"]
    return plain
