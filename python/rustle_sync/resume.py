# SPDX-License-Identifier: MPL-2.0

"""v2 piece transfers with pipelined requests and a verified local resume cache."""

from contextlib import closing, nullcontext, suppress
import os
import time

from .bandwidth import record_content
from .codec import decode, decode_prefix, encode, frame, pack, rolling_checksum, sha, uint
from .encrypted import (
    crypt_piece, crypt_piece_slice, decrypt_epieces, decrypt_file_data, decrypt_path, encrypt_path,
)
from .filesystem import safe_name, safe_path
from .manifest import verify_entry
from .pieces import PieceCache, validate_metadata
from .protocol import MAX_RECORD, OPERATION_TIMEOUT, StandardKey, SubstreamClosed, open_share
from .store import StandaloneStageProgress


MAGIC = b"\x13BitTorrent proto v2"
METADATA_EXTENSION = 2
METADATA_BLOCK_SIZE = 16384
MAX_PIPELINE = 16


class PieceRejected(OSError):
    pass


class PieceStream:
    def __init__(self, tunnel, login, count, *, retry_closed=False):
        self.tunnel = tunnel
        self.verbose = True
        self.request_size = 8192
        self.max_request = 32768
        self.remote_reqq = MAX_PIPELINE
        self.count = count
        self.available = None
        request = MAGIC + frame(login)
        for attempt in range(2):
            self.channel = tunnel.open()
            self.buffer = tunnel.substream_buffer(self.channel)
            tunnel.mux(3, self.channel, request)
            try:
                header = self.read(len(MAGIC))
                break
            except SubstreamClosed:
                # Only retry an unanswered file login on the same tunnel.
                if not retry_closed or attempt or self.buffer:
                    raise
                time.sleep(1)
        if header != MAGIC or decode(self.packet()) != login:
            raise ValueError("Peer did not echo the v2 file login")
        self.send(20, b"\0" + encode({
            b"m": {b"ut_metadata": METADATA_EXTENSION},
            b"reqq": 64, b"max_req": 32768,
        }))
        self.send(15)

    def read(self, size):
        if not 0 <= size <= MAX_RECORD:
            raise ValueError("Unsupported v2 record length")
        deadline = time.monotonic() + OPERATION_TIMEOUT
        while len(self.buffer) < size:
            frame_data = self.tunnel.receive(self.channel, 3, deadline=deadline)
            self.tunnel.append_substream(self.buffer, frame_data)
            if len(self.buffer) > MAX_RECORD:
                raise ValueError("v2 buffer exceeds prototype limit")
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result

    def packet(self):
        packet = self.read(uint(self.read(4)))
        kind = packet[:1]
        if kind == b"\x05":
            bitmap = packet[1:]
            padding = -self.count % 8
            if len(bitmap) != (self.count + 7) // 8 or bitmap[-1] & ((1 << padding) - 1):
                raise ValueError("Invalid v2 BITFIELD")
            self.available = {index for index in range(self.count) if bitmap[index // 8] & (0x80 >> (index % 8))}
        elif packet == b"\x0e":
            self.available = range(self.count)
        elif packet == b"\x0f":
            self.available = set()
        elif kind == b"\x04":
            if len(packet) != 5 or uint(packet[1:]) >= self.count:
                raise ValueError("Invalid v2 HAVE")
            if self.available is None:
                self.available = set()
            if isinstance(self.available, set):
                self.available.add(uint(packet[1:]))
        return packet

    def available_pieces(self, *, full_offer):
        if self.available is not None:
            return self.available
        if full_offer:
            return range(self.count)
        # The manifest carries a count, while only the file stream identifies individual pieces.
        for _ in range(64):
            self.packet()
            if self.available is not None:
                return self.available
        raise ValueError("Partial source did not announce its available pieces")

    def send(self, kind, payload=b""):
        self.tunnel.mux(3, self.channel, pack(len(payload) + 1) + bytes([kind]) + payload)

    def metadata(self):
        for _ in range(64):
            packet = self.packet()
            if packet.startswith(b"\x14\0"):
                hello = decode(packet[2:])
                break
        else:
            raise ValueError("Missing v2 extension handshake")
        offered_size = hello[b"metadata_size"]
        extension = hello[b"m"][b"ut_metadata"]
        self.remote_reqq = max(1, min(64, hello.get(b"reqq", MAX_PIPELINE)))
        self.max_request = min(32768, hello.get(b"max_req", 32768))
        if not 0 < offered_size <= MAX_RECORD or not 1 <= extension <= 255 or self.max_request <= 0:
            raise ValueError("Unsupported metadata size or v2 request limits")

        metadata = bytearray()
        for index, start in enumerate(range(0, offered_size, METADATA_BLOCK_SIZE)):
            if hasattr(self.tunnel, "maybe_ping"):
                self.tunnel.maybe_ping()
            self.send(20, bytes([extension]) + encode({b"msg_type": 0, b"piece": index}))
            for _ in range(64):
                packet = self.packet()
                if not packet.startswith(bytes([20, METADATA_EXTENSION])):
                    continue
                payload = packet[2:]
                header, offset = decode_prefix(payload)
                block = payload[offset:]
                if (
                    header.get(b"msg_type") != 1 or header.get(b"piece") != index
                    or header.get(b"total_size") != offered_size
                    or len(block) != min(METADATA_BLOCK_SIZE, offered_size - start)
                ):
                    raise ValueError("Unexpected v2 metadata block")
                metadata.extend(block)
                break
            else:
                raise ValueError("Missing v2 metadata block")
        obj = decode(bytes(metadata))
        return obj.get(b"info", obj)

    def block(self, index, offset, size):
        amount = min(size - offset, self.max_request, self.request_size)
        request = pack(index) + pack(offset) + pack(amount)
        self.send(6, request)
        if self.verbose:
            print(f"REQUEST piece={index} begin={offset} length={amount}", flush=True)
        for _ in range(128):
            packet = self.packet()
            if packet == b"\x10" + request:
                raise PieceRejected("Peer rejected the requested block")
            if packet.startswith(b"\x07"):
                if (
                    len(packet) != amount + 9 or uint(packet[1:5]) != index
                    or uint(packet[5:9]) != offset
                ):
                    raise ValueError("PIECE does not match its pending REQUEST")
                record_content(self.tunnel, amount, uploading=False)
                return packet[9:]
        raise ValueError("Missing v2 PIECE")

    def piece_blocks(self, index, start, size, *, max_blocks=None):
        """Yield contiguous blocks for `[start, size)` using a pipelined request window."""
        chunk_size = min(self.max_request, self.request_size)
        window = min(self.remote_reqq, MAX_PIPELINE)
        next_offset = start
        cursor = start
        pending = {}
        received = {}
        sent_count = 0
        rejected = False

        def fill_window():
            nonlocal next_offset, sent_count
            while not rejected and next_offset < size and len(pending) < window:
                if max_blocks is not None and sent_count >= max_blocks:
                    break
                amount = min(size - next_offset, chunk_size)
                self.send(6, pack(index) + pack(next_offset) + pack(amount))
                if self.verbose:
                    print(f"REQUEST piece={index} begin={next_offset} length={amount}", flush=True)
                pending[next_offset] = amount
                next_offset += amount
                sent_count += 1

        fill_window()
        while pending:
            if hasattr(self.tunnel, "maybe_ping"):
                self.tunnel.maybe_ping()
            for _ in range(128):
                packet = self.packet()
                if packet.startswith(b"\x10") and len(packet) == 13:
                    p_index, p_offset, p_len = uint(packet[1:5]), uint(packet[5:9]), uint(packet[9:13])
                    if p_index == index and pending.get(p_offset) == p_len:
                        pending.pop(p_offset)
                        rejected = True
                        break
                if packet.startswith(b"\x07"):
                    if len(packet) < 9:
                        raise ValueError("Truncated v2 PIECE")
                    p_index, p_offset = uint(packet[1:5]), uint(packet[5:9])
                    expected_len = pending.pop(p_offset, None)
                    if p_index != index or expected_len is None or len(packet) - 9 != expected_len:
                        raise ValueError("PIECE does not match its pending REQUEST")
                    record_content(self.tunnel, expected_len, uploading=False)
                    if not rejected:
                        received[p_offset] = packet[9:]
                    break
            else:
                raise ValueError("Missing v2 PIECE")

            fill_window()
            if not rejected:
                while cursor in received:
                    chunk = received.pop(cursor)
                    cursor += len(chunk)
                    yield chunk

        if rejected:
            raise PieceRejected("Peer rejected the requested block")


_UNPATCHED_BLOCK = PieceStream.block


def download_v2_bytes(
    tunnel, verifier, expected_hash, entry, *, request_size=None, verbose=False,
    encrypted=None, enc_key=None, hash_fn=sha, digest_size=20, sign_raw=False, retry_closed=False,
):
    """Download a verified v2 payload (such as a `type=5` extended attribute) into memory."""
    main = entry[b"main"]
    verify_entry(entry, verifier, expected_hash, hash_fn=hash_fn, sign_raw=sign_raw)
    path = tuple(main[b"path"])
    length = main[b"size"]
    if not path or any(not safe_name(part) for part in path) or length <= 0 or length > MAX_RECORD:
        raise ValueError("Unsupported v2 payload path or size")
    root_hash = main[b"hash"]
    plain_encrypted = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    login_path = decrypt_path(path, enc_key) if plain_encrypted else path
    pt_hashes = None
    stream = PieceStream(tunnel, {
        b"f": b"/".join(login_path), b"i": hash_fn(tunnel.share + b"\0".join(path) + root_hash), b"sig": entry[b"sig"],
    }, main[b"npieces"], retry_closed=retry_closed)
    stream.verbose = verbose
    stream.request_size = 32768 if request_size is None else request_size
    try:
        info = stream.metadata()
        validate_metadata(main, info, encrypted=encrypted, hash_fn=hash_fn, digest_size=digest_size)
        piece_len = info[b"piece length"]
        hashes = info[b"pieces"]
        if plain_encrypted and b"epieces" in info:
            pt_hashes = decrypt_epieces(info, enc_key)
            hashes = pt_hashes
        rp = info.get(b"rp")
        result = bytearray()
        for index in range(main[b"npieces"]):
            size = min(piece_len, length - index * piece_len)
            piece = bytearray()
            if getattr(type(stream), "block", None) is _UNPATCHED_BLOCK:
                for chunk in stream.piece_blocks(index, 0, size):
                    piece.extend(chunk)
            else:
                while len(piece) < size:
                    piece.extend(stream.block(index, len(piece), size))
            raw = bytes(piece)
            if len(raw) != size or hash_fn(raw) != hashes[digest_size * index:digest_size * (index + 1)]:
                stream.send(21, pack(index))
                raise ValueError("v2 piece hash mismatch")
            if rp is not None and rolling_checksum(raw) != rp[4 * index:4 * (index + 1)]:
                stream.send(21, pack(index))
                raise ValueError("v2 rolling checksum mismatch")
            result.extend(raw)
            stream.send(4, pack(index))
        payload = bytes(result)
        if enc_key is not None and not plain_encrypted:
            payload = decrypt_file_data(payload, info, enc_key)
        return payload, info
    finally:
        with suppress(EOFError, OSError):
            tunnel.mux(4, stream.channel)


def download_v2(
    tunnel, entry, output, cache, *, max_new=None, max_blocks=None,
    before_replace=None, verbose=False, compare=False, request_size=None,
    open_cache=None, preserve_metadata=False, install=True,
    peer_id=None, fail_on_bad_piece=True, retry_closed=False,
    enc_key=None, disk_path=None, logical_main=None,
    hash_fn=sha, digest_size=20,
):
    """Download a signed version with memory bounded by the piece length."""
    main = entry[b"main"]
    path = tuple(main[b"path"])
    length = main[b"size"]
    if not path or any(not safe_name(part) for part in path):
        raise ValueError("Invalid file path")
    if main[b"state"] != 1 or main[b"type"] != 1 or length <= 0:
        raise ValueError("Unsupported file type or size")
    root_hash = main[b"hash"]
    plain_encrypted = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    login_path = (
        disk_path if disk_path is not None else decrypt_path(path, enc_key)
    ) if plain_encrypted else path
    stream = PieceStream(tunnel, {
        b"f": b"/".join(login_path), b"i": hash_fn(tunnel.share + b"\0".join(path) + root_hash), b"sig": entry[b"sig"],
    }, main[b"npieces"], retry_closed=retry_closed)
    stream.verbose = verbose
    if request_size is not None:
        stream.request_size = request_size
    elif max_blocks is None:
        stream.request_size = 32768
    remote_peer = getattr(tunnel, "remote_peer", None) if peer_id is None else peer_id
    try:
        info = stream.metadata()
        stage_context = nullcontext()
        if open_cache is None:
            output.mkdir(parents=True, exist_ok=True)
            root = output.resolve()
            identifier = sha(tunnel.share + os.fsencode(root)).hex()
            stage_context = closing(StandaloneStageProgress(cache / f"cli-{identifier}.stage.sqlite3"))
        with stage_context as progress:
            cached = open_cache(info) if open_cache is not None else PieceCache(
                root, entry, info, hash_fn=hash_fn, digest_size=digest_size,
                store=progress, folder="cli", enc_key=enc_key,
                disk_path=decrypt_path(path, enc_key) if disk_path is None and enc_key is not None else disk_path,
            )
            complete = save_pieces(
                stream, entry, cached, max_new, max_blocks,
                peer_id=remote_peer, fail_on_bad_piece=fail_on_bad_piece,
                plain_pieces=plain_encrypted,
            )
            if not install:
                return cached if complete else None
            if not complete:
                return None
            out, size, digest, _ = cached.install(
                output, before_replace=before_replace, compare=compare,
                preserve_metadata=preserve_metadata,
                enc_key=enc_key, disk_path=disk_path, logical_main=logical_main,
            )
            if progress is not None:
                cached.discard()
            if verbose:
                print(f"Verified {out.name!r} {size} bytes sha256={digest}", flush=True)
            return out, cached.info
    finally:
        with suppress(EOFError, OSError):
            tunnel.mux(4, stream.channel)


def save_pieces(
    stream, entry, cached, max_new, max_blocks, *,
    peer_id=None, fail_on_bad_piece=True, max_bad_pieces=3, plain_pieces=False,
):
    local = cached.available()
    if len(local) == cached.count:
        return True
    remote = stream.available_pieces(full_offer=entry.get(b"have", cached.count) == cached.count)
    for index in sorted(local):
        if stream.verbose:
            print(f"Reused verified piece {index}", flush=True)
        stream.send(4, pack(index))
    downloaded = 0
    blocks = 0
    skipped = set()
    bad_count = 0
    while not cached.is_complete():
        if max_new is not None and downloaded >= max_new:
            print("Stopped after saving verified pieces", flush=True)
            return False
        index = cached.claim(remote, peer_id=peer_id, skip=skipped)
        if index is None:
            return cached.is_complete()
        bad_peer = None
        try:
            size = cached.piece_size(index)
            prefix = cached.prefix(index)
            plain_active = plain_pieces and cached.pt_hashes is not None
            pt_hash = cached.pt_hashes[20 * index:20 * (index + 1)] if plain_active else None
            if plain_active and prefix:
                prefix = crypt_piece(prefix, cached.enc_key, pt_hash, index * cached.length)
            if prefix and stream.verbose:
                print(f"Continuing piece {index} at {len(prefix)} unverified bytes", flush=True)
            saved = False
            try:
                for candidate in (prefix, b"") if prefix else (b"",):
                    data = bytearray(candidate)
                    if getattr(type(stream), "block", None) is _UNPATCHED_BLOCK:
                        remaining = None if max_blocks is None else max(0, max_blocks - blocks)
                        if remaining == 0 and len(data) < size:
                            staged = (
                                crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                                if plain_active else data
                            )
                            cached.save_prefix(index, staged)
                            print("Stopped after saving received blocks", flush=True)
                            return False
                        try:
                            for chunk in stream.piece_blocks(index, len(data), size, max_blocks=remaining):
                                data.extend(chunk)
                                blocks += 1
                        except (EOFError, OSError):
                            staged = (
                                crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                                if plain_active else data
                            )
                            cached.save_prefix(index, staged)
                            raise
                        if len(data) < size:
                            staged = (
                                crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                                if plain_active else data
                            )
                            cached.save_prefix(index, staged)
                            print("Stopped after saving received blocks", flush=True)
                            return False
                    else:
                        while len(data) < size:
                            if max_blocks is not None and blocks >= max_blocks:
                                staged = (
                                    crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                                    if plain_active else data
                                )
                                cached.save_prefix(index, staged)
                                print("Stopped after saving received blocks", flush=True)
                                return False
                            try:
                                data.extend(stream.block(index, len(data), size))
                            except (EOFError, OSError):
                                staged = (
                                    crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                                    if plain_active else data
                                )
                                cached.save_prefix(index, staged)
                                raise
                            blocks += 1
                    wire_data = (
                        crypt_piece(bytes(data), cached.enc_key, pt_hash, index * cached.length)
                        if plain_active else data
                    )
                    if cached.save(index, wire_data):
                        saved = True
                        break
                    if not candidate:
                        stream.send(21, pack(index))
                        if fail_on_bad_piece:
                            raise ValueError("PIECE does not match its signed metadata hash")
                        bad_peer = peer_id
                        skipped.add(index)
                        bad_count += 1
                        if stream.verbose:
                            print(f"Sent BAD_PIECE for piece {index}; switching source for this piece", flush=True)
                        break
                    cached.discard_prefix(index)
                    if stream.verbose:
                        print(f"Discarded invalid partial piece {index}", flush=True)
            except PieceRejected:
                skipped.add(index)
                continue
        finally:
            cached.release(index, bad_peer=bad_peer)
        if not saved:
            if bad_count >= max_bad_pieces:
                return cached.is_complete()
            continue
        downloaded += 1
        if stream.verbose:
            print(f"Saved verified piece {index}", flush=True)
        stream.send(4, pack(index))
    return cached.is_complete()


def resume(
    wire, address, port, key, name, output, cache, max_new, max_blocks=None, *,
    peer_id=None, fail_on_bad_piece=True,
):
    material = StandardKey(key)
    parts = safe_path(name)
    wire_parts = encrypt_path(parts, material.enc_key) if material.enc_key is not None else parts
    tunnel, state, verifier, _ = open_share(wire, address, port, key, peer_id=peer_id)
    plain_manifest = (
        material.encrypted and getattr(tunnel, "full_encryption_auth", False) and material.enc_key is not None
    )
    query_parts = parts if plain_manifest else wire_parts
    tunnel.message(state, {b"m": b"get_files", b"paths": [b"/" + b"/".join(query_parts) + b"//"]})
    manifest = tunnel.expect(state, b"files")
    matches = [entry for entry in manifest[b"files"] if entry[b"main"][b"path"] == list(query_parts)]
    if len(matches) != 1:
        raise ValueError("Expected exactly one manifest for the requested file")
    entry = matches[0]
    if plain_manifest:
        from .encrypted import encrypt_manifest_main
        if b"epart" in entry[b"main"]:
            raise ValueError("Plaintext D/E session offer must not contain epart")
        entry = {**entry, b"main": encrypt_manifest_main(entry[b"main"], material.enc_key)}
    material.verify_manifest(verifier, entry[b"sig"], entry[b"main"])
    result = download_v2(
        tunnel, entry, output, cache, max_new=max_new, max_blocks=max_blocks,
        verbose=True, compare=True, preserve_metadata=True,
        fail_on_bad_piece=fail_on_bad_piece, enc_key=material.enc_key,
        hash_fn=material.hash_fn, digest_size=material.digest_size,
    )
    tunnel.mux(4, state)
    if result is not None:
        return result[0]
    if max_new is None and max_blocks is None and fail_on_bad_piece:
        raise ValueError("This peer lacks some pieces; verified progress was saved in the cache")
    return None
