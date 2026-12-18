# SPDX-License-Identifier: MPL-2.0

"""Verified pieces retained independently of the peer that supplied them."""

import os
import shutil
from threading import Lock

from .codec import sha
from .encrypted import (
    crypt_piece, decrypt_epieces, decrypt_manifest_main, decrypt_path, encrypted_meta_hash,
)
from .filesystem import install_chunks, open_directory, open_source, write_file
from .protocol import MAX_RECORD


class SourceMetadataMismatch(ValueError):
    """A source uses a different piece layout than an in-memory cache."""


_REQUIRED_INFO_FIELDS = frozenset((b"length", b"piece length", b"pieces"))
_PLAIN_INFO_FIELDS = _REQUIRED_INFO_FIELDS | {b"rp"}


def validate_metadata(main, info, *, encrypted=None, hash_fn=sha, digest_size=20):
    if not isinstance(info, dict) or not _REQUIRED_INFO_FIELDS <= info.keys():
        raise ValueError("Missing piece metadata fields")
    size, length, hashes = info[b"length"], info[b"piece length"], info[b"pieces"]
    is_encrypted = (b"epart" in main or b"epieces" in info) if encrypted is None else bool(encrypted)
    if (type(length) is not int or not 0 < length <= MAX_RECORD
            or type(size) is not int or size <= 0 or size != main[b"size"]
            or not isinstance(hashes, bytes)):
        raise ValueError("Metadata does not match the signed file")
    if is_encrypted:
        epieces = info.get(b"epieces")
        if (not isinstance(epieces, bytes) or len(epieces) < 32 or (len(epieces) - 16) % 16 != 0
                or encrypted_meta_hash(info) != main[b"hash"]):
            raise ValueError("Encrypted metadata does not match the signed file")
    else:
        if info.keys() - _PLAIN_INFO_FIELDS:
            raise ValueError("Unexpected plain piece metadata fields")
        if hash_fn(hashes) != main[b"hash"]:
            raise ValueError("Metadata does not match the signed file")
    count = (size + length - 1) // length
    if len(hashes) != digest_size * count or main[b"npieces"] != count:
        raise ValueError("Invalid piece count")
    if not is_encrypted and b"rp" in info:
        checksums = info[b"rp"]
        if not isinstance(checksums, bytes) or len(checksums) != 4 * count:
            raise ValueError("Invalid rolling piece checksum length")


class PieceCache:
    def __init__(self, directory, entry, info, *, encrypted=None, hash_fn=sha, digest_size=20,
                 baseline=None, on_verified=None, share_root=None):
        main = entry[b"main"]
        validate_metadata(main, info, encrypted=encrypted, hash_fn=hash_fn, digest_size=digest_size)
        self.directory = directory
        self.share_root = share_root
        self.parts = (b".sync", b"Parts", entry[b"sig"].hex().encode("ascii")) if share_root is not None else ()
        if share_root is not None and directory != share_root.joinpath(".sync", "Parts", entry[b"sig"].hex()):
            raise ValueError("Share piece cache path does not match signed version")
        self.entry = entry
        self.info = info.copy()
        self.baseline = baseline
        self.on_verified = on_verified
        self.retired = False
        self.hash_fn = hash_fn
        self.digest_size = digest_size
        self.encrypted = (b"epart" in main or b"epieces" in info) if encrypted is None else bool(encrypted)
        self.count = main[b"npieces"]
        self.size = main[b"size"]
        self.length = info[b"piece length"]
        self.hashes = info[b"pieces"]
        self.lock = Lock()
        if self.share_root is not None:
            with open_directory(self.share_root, self.parts, create=True, mode=0o700):
                pass
        else:
            if directory.is_symlink():
                raise ValueError("Version cache is a symbolic link")
            directory.mkdir(parents=True, exist_ok=True)
        self.pieces = set()
        self.inflight = set()
        self.bad_peers = {}
        for index, _ in self.checked_files(directory):
            self.pieces.add(index)

    def check_source(self, info):
        validate_metadata(self.entry[b"main"], info, encrypted=self.encrypted,
                          hash_fn=self.hash_fn, digest_size=self.digest_size)
        if (
            info[b"length"], info[b"piece length"], info[b"pieces"], info.get(b"epieces"),
        ) != (self.size, self.length, self.hashes, self.info.get(b"epieces")):
            raise SourceMetadataMismatch("Source metadata differs from the cached version")

    def retire_unverified(self):
        """An idle zero-progress layout can be replaced by another valid source."""
        with self.lock:
            if self.pieces or self.inflight:
                return False
            self.retired = True
            # These prefixes were never verified under any layout.
            self._remove_cache()
            return True

    def piece_size(self, index):
        return min(self.length, self.size - index * self.length)

    def matches(self, index, data):
        size = self.digest_size
        return len(data) == self.piece_size(index) and self.hash_fn(data) == self.hashes[size * index:size * (index + 1)]

    def _location(self, directory):
        if directory == self.directory and self.share_root is not None:
            return self.share_root, self.parts
        return directory, ()

    def read(self, directory, name, size):
        root, parts = self._location(directory)
        try:
            with open_source(root, (*parts, name)) as file:
                return file.read(size + 1)
        except FileNotFoundError:
            return b""

    def _write(self, name, data):
        root, parts = self._location(self.directory)
        write_file(root, (*parts, name), data, create_parents=False)

    def _remove_cache(self):
        if self.share_root is None:
            shutil.rmtree(self.directory, ignore_errors=True)
            return
        # Use directory descriptors throughout; never recurse through a
        # directory another process could have put in the shared tree.
        try:
            with open_directory(self.share_root, self.parts[:-1]) as parent:
                with open_directory(self.share_root, self.parts) as directory:
                    for name in os.listdir(directory):
                        index = name.removesuffix(".partial")
                        if (index.isascii() and index.isdecimal()
                                or name.startswith(".rustle-sync-") and name.endswith(".tmp")):
                            try:
                                os.unlink(name, dir_fd=directory)
                            except OSError:
                                pass
                os.rmdir(self.parts[-1], dir_fd=parent)
        except OSError:
            pass

    def checked_files(self, directory):
        root, parts = self._location(directory)
        try:
            with open_directory(root, parts) as reader:
                names = os.listdir(reader)
        except OSError:
            return
        for name in names:
            if not name.isascii() or not name.isdecimal() or len(name) > len(str(self.count)):
                continue
            index = int(name)
            if index >= self.count or name != str(index):
                continue
            try:
                data = self.read(directory, name.encode("ascii"), self.piece_size(index))
            except (OSError, ValueError):
                continue
            if self.matches(index, data):
                yield index, data

    def import_verified(self, directory):
        for index, data in self.checked_files(directory):
            if index not in self.pieces:
                self.save(index, data)

    def available(self):
        with self.lock:
            return frozenset(self.pieces)

    def is_complete(self):
        with self.lock:
            return len(self.pieces) == self.count

    def claim(self, remote_available, *, peer_id=None, skip=()):
        with self.lock:
            if self.retired:
                return None
            bad = self.bad_peers.get(peer_id, ()) if peer_id is not None else ()
            for index in range(self.count):
                if (index in self.pieces or index in self.inflight
                        or index in bad or index in skip or index not in remote_available):
                    continue
                self.inflight.add(index)
                return index
            return None

    def release(self, index, *, bad_peer=None):
        with self.lock:
            self.inflight.discard(index)
            if bad_peer is not None:
                self.bad_peers.setdefault(bad_peer, set()).add(index)

    def bad_pieces(self, peer_id):
        with self.lock:
            return frozenset(self.bad_peers.get(peer_id, ()))

    def prefix(self, index):
        size = self.piece_size(index)
        prefix = self.read(self.directory, f"{index}.partial".encode("ascii"), size)
        return prefix if len(prefix) < size else b""

    def save_prefix(self, index, data):
        if data:
            with self.lock:
                if not self.retired:
                    self._write(f"{index}.partial".encode("ascii"), data)

    def discard_prefix(self, index):
        root, parts = self._location(self.directory)
        try:
            with open_directory(root, parts) as directory:
                os.unlink(f"{index}.partial".encode("ascii"), dir_fd=directory)
        except FileNotFoundError:
            pass

    def save(self, index, data):
        if not self.matches(index, data):
            return False
        with self.lock:
            if self.retired:
                return False
            self._write(str(index).encode("ascii"), data)
            self.pieces.add(index)
            self.inflight.discard(index)
            self.discard_prefix(index)
        # The callback may take the folder lock, so never hold the cache lock here.
        on_verified = self.on_verified
        if on_verified is not None:
            on_verified(self)
        return True

    def verified(self, index):
        with self.lock:
            try:
                data = self.read(self.directory, str(index).encode("ascii"), self.piece_size(index))
                if not self.matches(index, data):
                    raise OSError("Cached piece is missing or failed verification")
            except (OSError, ValueError):
                self.pieces.discard(index)
                raise
            return data

    def read_at(self, start, size):
        end = start + size
        result = bytearray()
        for index in range(start // self.length, (end + self.length - 1) // self.length):
            piece_start = index * self.length
            result.extend(self.verified(index)[max(0, start - piece_start):end - piece_start])
        return bytes(result)

    def chunks(self):
        for index in range(self.count):
            yield self.verified(index)

    def decrypted_chunks(self, enc_key):
        pt_pieces = decrypt_epieces(self.info, enc_key)
        for index in range(self.count):
            ct = self.verified(index)
            pt_hash = pt_pieces[20 * index:20 * (index + 1)]
            pt = crypt_piece(ct, enc_key, pt_hash, index * self.length)
            if sha(pt) != pt_hash:
                raise ValueError("Decrypted piece hash mismatch")
            yield pt

    def install(
        self, output, *, before_replace=None, compare=False, preserve_metadata=False,
        enc_key=None, disk_path=None, logical_main=None,
    ):
        output.mkdir(parents=True, exist_ok=True)
        main = self.entry[b"main"]
        if enc_key is not None:
            target_path = disk_path if disk_path is not None else decrypt_path(tuple(main[b"path"]), enc_key)
            meta_main = logical_main if logical_main is not None else decrypt_manifest_main(main, enc_key)
            stream = self.decrypted_chunks(enc_key)
        else:
            target_path = disk_path if disk_path is not None else tuple(main[b"path"])
            meta_main = logical_main if logical_main is not None else main
            stream = self.chunks()
        return install_chunks(
            output, target_path, stream,
            before_replace=before_replace, compare=compare,
            perm=meta_main.get(b"perm", 0o644) if preserve_metadata else None,
            mtime=meta_main.get(b"mtime") if preserve_metadata else None,
        )

    def discard(self):
        with self.lock:
            self.retired = True
            self._remove_cache()
            self.pieces.clear()
            self.inflight.clear()
            self.bad_peers.clear()


def piece_bitmap(count, indices, *, padded=False):
    """Encode a v2 BITFIELD or the bitmap used by the availability digest."""
    if padded:
        bitmap = bytearray(4 * ((count + 31) // 32))
        for index in indices:
            bitmap[index // 8] |= 1 << (index % 8)
    else:
        bitmap = bytearray((count + 7) // 8)
        for index in indices:
            bitmap[index // 8] |= 0x80 >> (index % 8)
    return bitmap
