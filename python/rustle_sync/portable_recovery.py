# SPDX-License-Identifier: MPL-2.0

"""Portable F-share recovery generations (ADR 0001)."""

from contextlib import contextmanager
from hashlib import sha1, sha256
import os
from pathlib import Path
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import decode, encode
from .encrypted import decrypt_manifest_main
from .filesystem import open_directory, open_source, safe_name
from .pieces import validate_metadata
from .protocol import MAX_RECORD
from .tree import is_sync_path


RECOVERY = (b".sync", b"Recovery")
BLOCKS = (*RECOVERY, b"blocks")


def _directory(root, parts):
    return open_directory(root, parts, create=True, mode=0o700)


def _atomic_write(directory, name, data):
    temporary = b".rustle-sync-" + secrets.token_hex(12).encode("ascii") + b".tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _read(root, path, maximum):
    with open_source(root, path) as source:
        if os.fstat(source.fileno()).st_size > maximum:
            raise ValueError("Portable recovery object exceeds size limit")
        data = source.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("Portable recovery object exceeds size limit")
        return data


def _verify_entry(key, verifier, path, entry, info):
    if (not isinstance(path, list) or not all(safe_name(part) for part in path)
            or not is_sync_path(path) or set(entry) != {b"main", b"sig"}):
        raise ValueError("Malformed portable recovery entry")
    main = entry[b"main"]
    if main[b"path"] != path or b"epart" not in main:
        raise ValueError("Recovery index path differs from signed encrypted manifest")
    try:
        key.verify_manifest(verifier, entry[b"sig"], main)
    except InvalidSignature as error:
        raise ValueError("Portable recovery manifest signature did not verify") from error
    kind, state = main[b"type"], main[b"state"]
    if state not in (1, 2) or kind not in (1, 2, 5):
        raise ValueError("Unsupported encrypted recovery record")
    size = main.get(b"size", 0)
    if type(size) is not int or size < 0 or (kind == 2 and size):
        raise ValueError("Malformed encrypted recovery size")
    if state == 1 and size:
        validate_metadata(main, info, encrypted=True)
        length = info[b"piece length"]
        if length % 16:
            raise ValueError("Invalid encrypted piece boundaries")
        return [(min(length, size - offset), info[b"pieces"][i * 20:(i + 1) * 20])
                for i, offset in enumerate(range(0, size, length))]
    if info is not None:
        raise ValueError("Unexpected piece metadata for empty or deleted recovery entry")
    return []


def _save_block(root, directory, data):
    digest = sha256(data).digest()
    name = digest.hex().encode("ascii")
    try:
        previous = _read(root, (*BLOCKS, name), len(data))
    except FileNotFoundError:
        _atomic_write(directory, name, data)
    else:
        if previous != data:
            raise ValueError("Existing portable recovery block is damaged")
    return [len(data), digest]


def wire_source(path, main):
    if main[b"type"] == 5:
        # See #451: F-only streams are stored separately from the file parent.
        return b".sync", b"EncryptedStreams", sha256(encode(list(path))).hexdigest().encode("ascii")
    return tuple(path)


def publish(root, key, public, records, *, expected_identity):
    """Publish committed records, keeping previously selected generations intact."""
    if not key.is_ciphertext_only or not key.verify_public(public):
        raise ValueError("Portable publication requires an F key and its public verification key")
    verifier = Ed25519PublicKey.from_public_bytes(public)

    def check_root():
        with open_directory(root, ()) as directory:
            status = os.fstat(directory)
            if (status.st_dev, status.st_ino) != tuple(expected_identity):
                raise OSError("F recovery share root changed")

    check_root()
    rows = []
    with _directory(root, BLOCKS) as block_dir:
        for path, original, info in sorted(records, key=lambda item: item[0]):
            path = list(path)
            entry = {b"main": original[b"main"], b"sig": original[b"sig"]}
            main = entry[b"main"]
            if main[b"state"] != 1 or not main.get(b"size"):
                info = None
            parts = _verify_entry(key, verifier, path, entry, info)
            blocks = []
            if main[b"state"] == 1 and main[b"type"] in (1, 5):
                with open_source(root, wire_source(path, main)) as source:
                    if os.fstat(source.fileno()).st_size != main.get(b"size", 0):
                        raise ValueError("Replica ciphertext size differs from signed recovery entry")
                    for size, signed_hash in parts:
                        data = source.read(size)
                        if len(data) != size or sha1(data).digest() != signed_hash:
                            raise ValueError("Replica ciphertext differs from signed piece hashes")
                        blocks.append(_save_block(root, block_dir, data))
                    if source.read(1):
                        raise ValueError("Replica ciphertext grew during recovery publication")
            row = {b"path": path, b"entry": entry, b"blocks": blocks}
            if info is not None:
                row[b"info"] = info
            rows.append(row)
        os.fsync(block_dir)
    index = encode({b"format": b"F", b"share_id": key.share,
                    b"public": public, b"entries": rows})
    if not rows:
        raise ValueError("Portable F recovery requires at least one signed record")
    if len(index) > MAX_RECORD:
        raise ValueError("Portable recovery index exceeds size limit")
    decode(index)
    selector = sha256(index).hexdigest().encode("ascii")
    with _directory(root, (*RECOVERY, selector)) as generation:
        _atomic_write(generation, b"index", index)
    with _directory(root, RECOVERY) as recovery:
        os.fsync(recovery)
        for parents in ((b".sync",), ()):
            with open_directory(root, parents) as directory:
                os.fsync(directory)
        check_root()
        _atomic_write(recovery, b"CURRENT", selector + b"\n")
    return selector


def is_portable(database, replica):
    return Path(database).resolve() == Path(replica).resolve() / ".sync" / "Recovery"


class _Blocks:
    """A bounded stream of independently verified signed ciphertext pieces."""

    def __init__(self, root, refs):
        self.root = root
        self.refs = iter(refs)
        self.buffer = b""
        self.offset = 0

    def read(self, size):
        result = bytearray()
        while len(result) < size:
            if self.offset == len(self.buffer):
                item = next(self.refs, None)
                if item is None:
                    break
                length, digest, signed = item
                self.buffer = _read(self.root, (*BLOCKS, digest.hex().encode("ascii")), length)
                if (len(self.buffer) != length or sha256(self.buffer).digest() != digest
                        or sha1(self.buffer).digest() != signed):
                    raise ValueError("Portable recovery ciphertext failed piece verification")
                self.offset = 0
            count = min(size - len(result), len(self.buffer) - self.offset)
            result.extend(self.buffer[self.offset:self.offset + count])
            self.offset += count
        return bytes(result)


class PortableReplica:
    def __init__(self, root, key, public=None):
        self.root = root
        self.key = key
        self.refs = {}
        selector = _read(root, (*RECOVERY, b"CURRENT"), 65)
        if (len(selector) != 65 or selector[-1:] != b"\n"
                or any(byte not in b"0123456789abcdef" for byte in selector[:-1])):
            raise ValueError("Invalid portable recovery CURRENT selector")
        raw = _read(root, (*RECOVERY, selector[:-1], b"index"), MAX_RECORD)
        if sha256(raw).hexdigest().encode("ascii") != selector[:-1]:
            raise ValueError("Portable recovery index differs from selected generation")
        index = decode(raw)
        if encode(index) != raw:
            raise ValueError("Noncanonical portable recovery index")
        if (set(index) != {b"format", b"share_id", b"public", b"entries"} or index[b"format"] != b"F"
                or index[b"share_id"] != key.share or not key.verify_public(index[b"public"])
                or public is not None and public != index[b"public"]):
            raise ValueError("Portable recovery index does not match the share key")
        self.rows = index[b"entries"]
        if not isinstance(self.rows, list) or not self.rows:
            raise ValueError("Malformed or empty portable recovery inventory")
        self.verifier = Ed25519PublicKey.from_public_bytes(index[b"public"])

    def entries(self):
        previous = None
        for row in self.rows:
            if not isinstance(row, dict) or set(row) - {b"path", b"entry", b"info", b"blocks"}:
                raise ValueError("Malformed portable recovery row")
            path, entry, info, blocks = row[b"path"], row[b"entry"], row.get(b"info"), row[b"blocks"]
            parts = _verify_entry(self.key, self.verifier, path, entry, info)
            wire = tuple(path)
            if previous is not None and wire <= previous:
                raise ValueError("Duplicate or unsorted recovery wire path")
            previous = wire
            if not isinstance(blocks, list) or len(blocks) != len(parts):
                raise ValueError("Recovery block list differs from signed piece metadata")
            refs = []
            for block, (length, signed) in zip(blocks, parts):
                if (not isinstance(block, list) or len(block) != 2 or type(block[0]) is not int
                        or block[0] != length or not isinstance(block[1], bytes) or len(block[1]) != 32):
                    raise ValueError("Malformed portable recovery block reference")
                refs.append((length, block[1], signed))
            logical = decrypt_manifest_main(entry[b"main"], self.key.enc_key)
            if logical[b"type"] == 3 and entry[b"main"].get(b"size", 0):
                raise ValueError("Nonempty encrypted symbolic link")
            if entry[b"main"][b"state"] == 2:
                continue
            if logical[b"type"] in (1, 5):
                self.refs[wire] = refs
            # Current offline export reports xattrs skipped (#451);
            # authenticate every ciphertext piece regardless.
            if logical[b"type"] == 5:
                with self.open(wire) as source:
                    while source.read(256 * 1024):
                        pass
            yield wire, logical, info

    @contextmanager
    def open(self, wire):
        yield _Blocks(self.root, self.refs.pop(wire))
