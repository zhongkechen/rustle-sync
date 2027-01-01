# SPDX-License-Identifier: MPL-2.0

"""Verified pieces retained independently of the peer that supplied them."""

from contextlib import contextmanager
import os
from pathlib import Path
import stat
from threading import Lock

_POSIX_CACHE_AVAILABLE = os.name == "posix"
if _POSIX_CACHE_AVAILABLE:
    import fcntl

from .codec import sha
from .encrypted import (
    crypt_piece, decrypt_epieces, decrypt_manifest_main, decrypt_path, encrypted_meta_hash,
)
from .filesystem import install_chunks, manifest_mode, open_directory, open_source, safe_name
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


def staged_path(parts):
    if not parts or any(not safe_name(part) for part in parts):
        raise ValueError("Invalid staged file path")
    name = sha(b"".join(part + b"\0" for part in parts)).hex().upper().encode("ascii") + b".!sync"
    return b".sync", name


class PieceCache:
    def __init__(self, root, entry, info, *, encrypted=None, hash_fn=sha, digest_size=20,
                 baseline=None, on_verified=None, store=None, folder=None, disk_path=None,
                 enc_key=None, legacy_placeholder=False):
        if not _POSIX_CACHE_AVAILABLE:
            raise NotImplementedError("Native piece-cache storage is not supported on this platform")
        main = entry[b"main"]
        validate_metadata(main, info, encrypted=encrypted, hash_fn=hash_fn, digest_size=digest_size)
        self.root = Path(root)
        self.disk_path = tuple(main[b"path"]) if disk_path is None else tuple(disk_path)
        self.parts = staged_path(self.disk_path)
        self.directory = self.root / os.fsdecode(self.parts[0]) / os.fsdecode(self.parts[1])
        self.path_key = b"/".join(main[b"path"])
        self.signature = entry[b"sig"]
        self.store, self.folder = store, folder
        self.enc_key = enc_key
        self.pt_hashes = decrypt_epieces(info, enc_key) if enc_key is not None else None
        self.legacy_placeholder = legacy_placeholder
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
        self.pieces = set()
        self.inflight = set()
        self.bad_peers = {}
        self.identity = None
        self.progress = store.stage_progress(folder, self.path_key, self.signature) if store is not None else {}
        for index, length in self.progress.items():
            if 0 <= index < self.count and length == self.piece_size(index):
                try:
                    self._verified_disk_piece(index)
                except (OSError, ValueError):
                    continue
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

    def _crypt(self, index, data):
        if self.pt_hashes is not None:
            digest = self.pt_hashes[index * 20:(index + 1) * 20]
            return crypt_piece(data, self.enc_key, digest, index * self.length)
        return data

    def _read_range(self, parts, index, size):
        with open_source(self.root, parts) as fd:
            status = os.fstat(fd.fileno())
            if status.st_nlink != 1:
                raise OSError("Refusing a linked staging file")
            blob = os.pread(fd.fileno(), size, index * self.length)
            if parts == self.parts:
                self.identity = status.st_dev, status.st_ino
        return blob

    def _verified_disk_piece(self, index):
        sources = (self.parts,)
        if self.legacy_placeholder:
            sources += (self.disk_path[:-1] + (self.disk_path[-1] + b".rsls",),)
        size = self.piece_size(index)
        for parts in sources:
            try:
                data = self._read_range(parts, index, size)
            except FileNotFoundError:
                continue
            wire = self._crypt(index, data)
            if self.matches(index, wire):
                return wire
            # Readable encrypted source state may have an existing wire-format
            # staged range. Authenticate it without rewriting the stopped source.
            if self.pt_hashes is not None and self.matches(index, data):
                return data
        raise OSError("Staged piece is missing or failed verification")

    def _remember(self, index, length):
        if self.store is not None:
            if length:
                self.store.put_stage_progress(self.folder, self.path_key, self.signature, index, length)
            else:
                self.store.remove_stage_progress(self.folder, self.path_key, self.signature, index)
        if length:
            self.progress[index] = length
        else:
            self.progress.pop(index, None)

    @contextmanager
    def _stage_writer(self):
        with open_directory(self.root, self.parts[:-1], create=True, mode=0o700) as directory:
            fd = os.open(self.parts[-1], os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=directory)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                status = os.fstat(fd)
                current = os.stat(self.parts[-1], dir_fd=directory, follow_symlinks=False)
                identity = status.st_dev, status.st_ino
                if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
                        or identity != (current.st_dev, current.st_ino)):
                    raise OSError("Refusing unsafe staging file")
                self.identity = identity
                yield fd
                os.fsync(directory)
            finally:
                os.close(fd)

    def _write_range(self, index, data):
        data = self._crypt(index, data)
        start = index * self.length
        with self._stage_writer() as fd:
            remaining = memoryview(data)
            while remaining:
                count = os.pwrite(fd, remaining, start)
                if not count:
                    raise OSError("Incomplete staged write")
                start += count
                remaining = remaining[count:]
            os.fsync(fd)
        self._remember(index, len(data))

    def _remove_cache(self):
        if self.store is not None:
            self.store.remove_stage_progress(self.folder, self.path_key, self.signature)
        self.progress.clear()
        if self.identity is None:
            return
        try:
            with open_directory(self.root, self.parts[:-1]) as directory:
                fd = os.open(self.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    status = os.fstat(fd)
                    current = os.stat(self.parts[-1], dir_fd=directory, follow_symlinks=False)
                    if self.identity == (status.st_dev, status.st_ino) == (current.st_dev, current.st_ino):
                        os.unlink(self.parts[-1], dir_fd=directory)
                finally:
                    os.close(fd)
        except OSError:
            pass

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
        with self.lock:
            length = self.progress.get(index, 0)
            if not 0 < length < self.piece_size(index):
                return b""
            try:
                prefix = self._read_range(self.parts, index, length)
            except FileNotFoundError:
                return b""
            return self._crypt(index, prefix) if len(prefix) == length else b""

    def save_prefix(self, index, data):
        if not 0 < len(data) < self.piece_size(index):
            return
        with self.lock:
            if self.retired or index in self.pieces:
                return
            self._write_range(index, data)

    def discard_prefix(self, index):
        with self.lock:
            if not self.retired and index not in self.pieces:
                self._remember(index, 0)

    def save(self, index, data):
        if not self.matches(index, data):
            return False
        with self.lock:
            if self.retired:
                return False
            self._write_range(index, data)
            self.pieces.add(index)
            self.inflight.discard(index)
        # The callback may take the folder lock, so never hold the cache lock here.
        on_verified = self.on_verified
        if on_verified is not None:
            on_verified(self)
        return True

    def verified(self, index):
        with self.lock:
            if self.retired or index not in self.pieces:
                raise OSError("Staged piece is unavailable")
            try:
                return self._verified_disk_piece(index)
            except (OSError, ValueError):
                self.pieces.discard(index)
                self._remember(index, 0)
                raise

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
        enc_key=None, disk_path=None, logical_main=None, owner=None,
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
            perm=manifest_mode(meta_main, 0o644) if preserve_metadata else None,
            mtime=meta_main.get(b"mtime") if preserve_metadata else None, owner=owner,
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
