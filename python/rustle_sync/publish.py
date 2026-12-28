# SPDX-License-Identifier: MPL-2.0

"""Publish signed files, directories, and deletions and serve v2 or v3 content requests."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .bandwidth import record_content
from .codec import decode, encode, frame, pack, sha, uint
from .download import V3_MAX_SIZE
from .encrypted import (
    EncryptedFileSource, crypt_piece_slice, decrypt_epieces, decrypt_manifest_main,
    encrypt_file_data, encrypt_manifest_main, encrypt_path, encrypt_piece_metadata,
    encrypted_meta_hash,
)
from .filedata import FileSource, PIECE_SIZE, piece_length, piece_metadata
from .filesystem import safe_name, safe_path, safe_symlink_target
from .manifest import manifest_entries, node_children, node_summary_and_children, verify_entry
from .pieces import PieceCache, piece_bitmap
from .placeholders import read_marker
from .protocol import MAX_RECORD, StandardKey, SubstreamClosed, Tunnel, open_state
from .resume import MAGIC as V2, METADATA_BLOCK_SIZE, METADATA_EXTENSION
from .streams import StreamRules, list_xattrs
from .tree import Tree


V3 = b"\x13BitTorrent proto v3"
MANIFEST_BATCH_SIZE = 500
PUBLISH_OFFER_PAGE = 128
PUBLISH_OFFER_IDLE = 20
PUBLISH_OFFER_POLL = .1


def metadata(data, *, piece_size_override=None, enc_key=None, hash_fn=sha):
    length = data_size(data)
    size = piece_length(length) if piece_size_override is None else piece_size_override
    reader = data.read_at if hasattr(data, "read_at") else (lambda offset, amount: data[offset:offset + amount])
    if enc_key is not None:
        return encrypt_piece_metadata(reader, length, size, enc_key)
    return piece_metadata(reader, length, size, hash_fn=hash_fn)


def data_size(source):
    return source.size if isinstance(source, (FileSource, PieceCache, EncryptedFileSource)) else len(source)


def read_data(source, start, size):
    if isinstance(source, (FileSource, PieceCache, EncryptedFileSource)):
        return source.read_at(start, size)
    return source[start:start + size]


def v3_reply(source, info):
    meta = encode({b"info": info})
    if data_size(source) + len(meta) + 64 > MAX_RECORD:
        raise ValueError("Use a v2 data stream for this file size")
    return {b"data": read_data(source, 0, data_size(source)), b"meta": meta}


class V2Upload:
    def __init__(
        self, tunnel, channel, login, source, info, pieces=None, *,
        max_request=131072, digest_size=20, plain_enc_key=None,
    ):
        self.tunnel = tunnel
        self.channel = channel
        self.source = source
        self.length = info[b"piece length"]
        self.size = info[b"length"]
        self.pieces = pieces
        self.count = len(info[b"pieces"]) // digest_size
        self.plain_enc_key = plain_enc_key
        self.pt_hashes = (
            decrypt_epieces(info, plain_enc_key)
            if plain_enc_key is not None and b"epieces" in info else None
        )
        self.extension = None
        self.sent_data = False
        self.meta = encode(info)
        if len(self.meta) > MAX_RECORD:
            raise ValueError("v2 metadata exceeds the record limit")
        tunnel.mux(3, channel, V2 + frame(login))
        self.send(20, b"\0" + encode({
            b"m": {b"ut_metadata": METADATA_EXTENSION}, b"metadata_size": len(self.meta),
            b"reqq": 64, b"max_req": min(self.length, max_request),
        }))
        if pieces is None:
            self.send(14)
        else:
            if not pieces or any(not 0 <= index < self.count for index in pieces):
                raise ValueError("Availability contains an invalid piece index")
            bitfield = piece_bitmap(self.count, pieces)
            self.send(5, bitfield)
            if getattr(tunnel, "verbose", True):
                print(f"Advertised v2 BITFIELD {bitfield.hex()}", flush=True)

    def send(self, kind, payload=b""):
        self.tunnel.mux(3, self.channel, pack(len(payload) + 1) + bytes([kind]) + payload)

    def packet(self, packet):
        if packet.startswith(b"\x14\0"):
            self.extension = decode(packet[2:])[b"m"][b"ut_metadata"]
            if not 1 <= self.extension <= 255:
                raise ValueError("Invalid v2 metadata extension ID")
        elif packet.startswith(bytes([20, METADATA_EXTENSION])):
            request = decode(packet[2:])
            piece = request.get(b"piece", -1)
            if self.extension is None or request.get(b"msg_type") != 0 or not isinstance(piece, int):
                raise ValueError("Unexpected v2 metadata request")
            start = piece * METADATA_BLOCK_SIZE
            if not 0 <= start < len(self.meta):
                raise ValueError("v2 metadata request lies outside the metadata")
            header = encode({b"msg_type": 1, b"piece": piece, b"total_size": len(self.meta)})
            self.send(20, bytes([self.extension]) + header + self.meta[start:start + METADATA_BLOCK_SIZE])
        elif packet.startswith(b"\x06"):
            if len(packet) != 13:
                raise ValueError("Invalid v2 request size")
            index, offset, size = (uint(packet[i:i + 4]) for i in (1, 5, 9))
            start = index * self.length + offset
            if not 0 <= offset < offset + size <= self.length or start + size > self.size:
                raise ValueError("v2 request lies outside the signed file")
            if self.pieces is not None and index not in self.pieces:
                self.send(16, packet[1:])
                return None
            try:
                data = read_data(self.source, start, size)
            except (OSError, ValueError):
                self.send(16, packet[1:])
                return None
            if self.pt_hashes is not None:
                data = crypt_piece_slice(
                    data, self.plain_enc_key, self.pt_hashes[20 * index:20 * (index + 1)],
                    index * self.length, offset,
                )
            self.send(7, packet[1:9] + data)
            record_content(self.tunnel, len(data), uploading=True)
            self.sent_data = True
            return index, offset, size
        return None


def serve_v2(tunnel, channel, login, buf, data, info, pieces=None, *, digest_size=20, plain_enc_key=None):
    upload = V2Upload(
        tunnel, channel, login, data, info, pieces,
        digest_size=digest_size, plain_enc_key=plain_enc_key,
    )
    offsets = {}
    complete = set()
    while True:
        try:
            while len(buf) < 4 or len(buf) < 4 + uint(buf[:4]):
                buf.extend(tunnel.receive(channel, 3))
                if len(buf) > MAX_RECORD:
                    raise ValueError("v2 upload buffer exceeds prototype limit")
        except EOFError:
            if upload.sent_data:
                return
            raise
        end = 4 + uint(buf[:4])
        packet = bytes(buf[4:end])
        del buf[:end]
        served = upload.packet(packet)
        if served is None:
            continue
        index, offset, size = served
        if getattr(tunnel, "verbose", True):
            print(f"Served v2 piece={index} begin={offset} length={size}", flush=True)
        if pieces is not None and offset == offsets.get(index, 0):
            offsets[index] = offset + size
            if offsets[index] == min(upload.length, upload.size - index * upload.length):
                complete.add(index)
            if complete == pieces:
                time.sleep(2)
                tunnel.mux(4, channel)
                return


def serve_file(
    tunnel, name, manifest, data, info, pieces=None, *,
    v2_server=serve_v2, hash_fn=sha, digest_size=20, enc_key=None,
):
    path = manifest[b"main"][b"path"]
    if name != b"/".join(path):
        raise ValueError("File name differs from the signed path")
    plain_enc_key = (
        enc_key
        if enc_key is not None and getattr(tunnel, "full_encryption_auth", False) and b"epart" in manifest[b"main"]
        else None
    )
    login_name = b"/".join(decrypt_manifest_main(manifest[b"main"], plain_enc_key)[b"path"]) if plain_enc_key else name
    common = {
        b"f": login_name, b"i": hash_fn(tunnel.share + b"\0".join(path) + manifest[b"main"][b"hash"]),
        b"sig": manifest[b"sig"],
    }
    pending = {}
    transfer = None
    for _ in range(256):
        operation, channel, payload = tunnel.read_frame()
        if operation == 1:
            tunnel.mux(2, channel)
            pending[channel] = bytearray()
        elif operation == 4:
            if channel == transfer:
                return 3
            pending.pop(channel, None)
        elif operation == 3 and channel in pending:
            buf = pending[channel]
            buf.extend(payload)
            if len(buf) > MAX_RECORD:
                raise ValueError("Incoming substream is too large")
            if len(buf) < len(V3):
                continue
            if buf[0] == 19:
                magic = bytes(buf[:len(V3)])
                if magic not in (V2, V3):
                    raise ValueError("Unexpected file substream magic")
                if len(buf) < len(V3) + 4:
                    continue
                end = len(V3) + 4 + uint(buf[len(V3):len(V3) + 4])
                if end > MAX_RECORD:
                    raise ValueError("Invalid v3 login size")
                if len(buf) < end:
                    continue
                login = decode(bytes(buf[len(V3) + 4:end]))
                if magic == V2:
                    if login != common:
                        raise ValueError("v2 request does not match the signed manifest")
                    if v2_server is serve_v2:
                        v2_server(
                            tunnel, channel, login, buf[end:], data, info, pieces,
                            digest_size=digest_size, plain_enc_key=plain_enc_key,
                        )
                    else:
                        v2_server(tunnel, channel, login, buf[end:], data, info, pieces)
                    return 2
                if b"epart" in manifest[b"main"]:
                    # Encrypted sessions refuse direct torrents so peers fall back to v2.
                    tunnel.mux(4, channel)
                    del pending[channel]
                    continue
                if pieces is not None:
                    raise ValueError("Partial offers require a v2 data substream")
                expected = {**common, b"p": tunnel.remote_peer, b"s": tunnel.share}
                if login != expected:
                    raise ValueError("v3 request does not match the signed manifest")
                response = v3_reply(data, info)
                tunnel.message(channel, response)
                transfer = channel
                del pending[channel]
                print(f"Served v3 {os.fsdecode(name)!r} sha256={hashlib.sha256(response[b'data']).hexdigest()}", flush=True)
            elif len(buf) >= 4 + uint(buf[:4]):
                # The original peer can send a separate state notification.
                tunnel.mux(4, channel)
                del pending[channel]
    raise ValueError("No completed file transfer")


def serve_files(tunnel, items, *, hash_fn=sha, digest_size=20, enc_key=None):
    """Concurrently serve multiple published files across interleaved v2 and v3 substreams."""
    by_info_hash = {}
    remaining = set()
    plain_encrypted = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    for name, manifest, source, info in items:
        path = manifest[b"main"][b"path"]
        if name != b"/".join(path):
            raise ValueError("File name differs from the signed path")
        info_hash = hash_fn(tunnel.share + b"\0".join(path) + manifest[b"main"][b"hash"])
        plain_enc_key = enc_key if plain_encrypted and b"epart" in manifest[b"main"] else None
        login_name = b"/".join(decrypt_manifest_main(manifest[b"main"], plain_enc_key)[b"path"]) if plain_enc_key else name
        by_info_hash[info_hash] = (login_name, manifest, source, info, plain_enc_key)
        remaining.add(info_hash)

    pending = {}
    v3_transfers = {}
    v2_uploads = {}
    idle = 0

    def drain_v2(upload, buf):
        while len(buf) >= 4:
            rec_len = uint(buf[:4])
            if rec_len > MAX_RECORD:
                raise ValueError("v2 upload buffer exceeds prototype limit")
            if len(buf) < 4 + rec_len:
                break
            pkt = bytes(buf[4:4 + rec_len])
            del buf[:4 + rec_len]
            served = upload.packet(pkt)
            if served is not None and getattr(tunnel, "verbose", True):
                index, offset, size = served
                print(f"Served v2 piece={index} begin={offset} length={size}", flush=True)

    while remaining or v3_transfers or v2_uploads:
        operation, channel, payload = tunnel.read_frame()
        if operation == 1:
            tunnel.mux(2, channel)
            pending[channel] = bytearray()
            continue
        if operation == 4:
            if channel in v3_transfers:
                remaining.discard(v3_transfers.pop(channel))
                idle = 0
            elif channel in v2_uploads:
                info_hash, upload, _ = v2_uploads.pop(channel)
                if not upload.sent_data:
                    raise EOFError("Peer closed v2 upload substream before receiving data")
                remaining.discard(info_hash)
                idle = 0
            else:
                pending.pop(channel, None)
            continue
        if operation != 3:
            continue
        if channel in v2_uploads:
            _, upload, buf = v2_uploads[channel]
            buf.extend(payload)
            if len(buf) > MAX_RECORD:
                raise ValueError("v2 upload buffer exceeds prototype limit")
            drain_v2(upload, buf)
            idle = 0
            continue
        if channel not in pending:
            idle += 1
            if idle > 1024:
                raise ValueError("No completed file transfers")
            continue

        buf = pending[channel]
        buf.extend(payload)
        if len(buf) > MAX_RECORD:
            raise ValueError("Incoming substream is too large")
        if len(buf) < len(V3):
            continue
        if buf[0] == 19:
            magic = bytes(buf[:len(V3)])
            if magic not in (V2, V3):
                raise ValueError("Unexpected file substream magic")
            if len(buf) < len(V3) + 4:
                continue
            end = len(V3) + 4 + uint(buf[len(V3):len(V3) + 4])
            if end > MAX_RECORD:
                raise ValueError("Invalid file login size")
            if len(buf) < end:
                continue
            login = decode(bytes(buf[len(V3) + 4:end]))
            info_hash = login.get(b"i")
            if info_hash not in by_info_hash:
                raise ValueError("File request does not match any published manifest")
            name, manifest, source, info, plain_enc_key = by_info_hash[info_hash]
            common = {b"f": name, b"i": info_hash, b"sig": manifest[b"sig"]}
            if magic == V2:
                if login != common:
                    raise ValueError("v2 request does not match the signed manifest")
                del pending[channel]
                upload = V2Upload(
                    tunnel, channel, login, source, info,
                    digest_size=digest_size, plain_enc_key=plain_enc_key,
                )
                rest = bytearray(buf[end:])
                drain_v2(upload, rest)
                v2_uploads[channel] = (info_hash, upload, rest)
            else:
                if b"epart" in manifest[b"main"]:
                    # Encrypted sessions refuse direct torrents so peers fall back to v2.
                    tunnel.mux(4, channel)
                    del pending[channel]
                    idle = 0
                    continue
                expected = {**common, b"p": tunnel.remote_peer, b"s": tunnel.share}
                if login != expected:
                    raise ValueError("v3 request does not match the signed manifest")
                response = v3_reply(source, info)
                tunnel.message(channel, response)
                v3_transfers[channel] = info_hash
                del pending[channel]
                print(
                    f"Served v3 {os.fsdecode(name)!r} sha256={hashlib.sha256(response[b'data']).hexdigest()}",
                    flush=True,
                )
            idle = 0
        elif len(buf) >= 4 + uint(buf[:4]):
            tunnel.mux(4, channel)
            del pending[channel]


def _inspect_remote_branch(
    tunnel, channel, verifier, root_children, top_name, *, hash_fn=sha, digest_size=20, sign_raw=False,
    enc_key=None,
):
    """Fetch and verify all existing manifests under one root entry `top_name`."""
    plain_manifest = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    if plain_manifest:
        from .encrypted import encrypt_manifest_main
    if top_name not in root_children:
        return {}
    directories = {(): root_children}
    entries = {}
    for entry in manifest_entries(tunnel, channel, [top_name]):
        main = entry[b"main"]
        path = tuple(main[b"path"])
        for depth in range(1, len(path)):
            parent = path[:depth]
            if parent not in directories:
                digest = directories[parent[:-1]][parent[-1]]
                directories[parent] = node_children(
                    tunnel, channel, parent, digest, hash_fn=hash_fn, digest_size=digest_size,
                )
        expected = directories[path[:-1]][path[-1]]
        leaf = hash_fn(encode(main))
        verify_key = enc_key if plain_manifest else None
        if main[b"type"] in (1, 2):
            if leaf != expected:
                summary, children = node_summary_and_children(
                    tunnel, channel, path, expected, hash_fn=hash_fn, digest_size=digest_size,
                )
                if summary != leaf:
                    raise ValueError("Node summary does not match its signed manifest")
                directories[path] = children
            verify_entry(entry, verifier, leaf, hash_fn=hash_fn, sign_raw=sign_raw, enc_key=verify_key)
        else:
            verify_entry(entry, verifier, expected, hash_fn=hash_fn, sign_raw=sign_raw, enc_key=verify_key)
        if plain_manifest:
            if b"epart" in main:
                raise ValueError("Plaintext D/E session offer must not contain epart")
            wire_main = encrypt_manifest_main(main, enc_key)
            entries[tuple(wire_main[b"path"])] = {**entry, b"main": wire_main}
        else:
            entries[path] = entry
    return entries


def _next_version(old, peer, now):
    if old is None:
        return now, 1
    version = max(now, old[b"time"] + 1)
    counter = old.get(b"otime", 0) + 1 if old[b"owner"] == peer else 1
    return version, counter


def _sign_manifest(signing, main, *, have=None, enc_key=None, hash_fn=sha, sign_raw=False):
    wire_main = encrypt_manifest_main(main, enc_key) if enc_key is not None else main
    raw = encode(wire_main)
    payload = raw if sign_raw else hash_fn(raw)
    manifest = {b"main": wire_main, b"sig": signing.sign(payload)}
    if have is not None:
        manifest[b"have"] = have
    return manifest


def _logical_previous(previous, enc_key=None):
    if previous is None:
        return None
    main = previous[b"main"]
    return decrypt_manifest_main(main, enc_key) if enc_key is not None else main


def _wire_parts(parts, enc_key=None):
    return encrypt_path(parts, enc_key) if enc_key is not None else parts


def _wrap_payload(payload, info, enc_key=None):
    if enc_key is None:
        return payload
    if isinstance(payload, FileSource):
        return EncryptedFileSource(payload, enc_key, info)
    return encrypt_file_data(payload, info, enc_key)


def _build_file_manifest(
    signing, peer, parts, length, info, previous, *,
    now, perm=None, mtime=None, replace=False, enc_key=None, hash_fn=sha, digest_size=20, sign_raw=False,
):
    old = _logical_previous(previous, enc_key)
    if old is not None and old[b"state"] == 1:
        if not replace:
            raise ValueError("The requested name already exists in the original share")
        if old[b"type"] != 1:
            raise ValueError("Replacing a path requires an existing live regular file")
    if length == 0:
        if old is not None and old[b"state"] == 1 and old[b"size"] == 0:
            return None
        version, counter = _next_version(old, peer, now)
        file_perm = (old[b"perm"] if old is not None else 0o644) if perm is None else perm
        file_mtime = now if mtime is None else mtime
        main = {
            b"path": list(parts), b"type": 1, b"state": 1, b"size": 0,
            b"perm": file_perm, b"mtime": file_mtime, b"time": version, b"otime": counter,
            b"owner": peer, b"write_times": 1,
        }
        return _sign_manifest(signing, main, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)

    count = len(info[b"pieces"]) // digest_size
    content_hash = encrypted_meta_hash(info) if enc_key is not None else hash_fn(info[b"pieces"])
    if (
        old is not None and old[b"state"] == 1
        and old.get(b"hash") == content_hash and previous.get(b"have", 0) == count
    ):
        return None
    version, counter = _next_version(old, peer, now)
    file_perm = (old[b"perm"] if old is not None else 0o644) if perm is None else perm
    file_mtime = now if mtime is None else mtime
    main = {
        b"path": list(parts), b"type": 1, b"state": 1, b"size": length,
        b"hash": content_hash, b"npieces": count,
        b"perm": file_perm, b"mtime": file_mtime, b"time": version, b"otime": counter,
        b"owner": peer, b"write_times": 1,
    }
    return _sign_manifest(signing, main, have=count, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)


def _build_dir_manifest(
    signing, peer, parts, previous, *, now, perm=0o755, mtime=None, enc_key=None, hash_fn=sha, sign_raw=False,
):
    old = _logical_previous(previous, enc_key)
    if old is not None and old[b"state"] == 1:
        if old[b"type"] != 2:
            raise ValueError(f"Parent path {parts!r} exists as a non-directory on the peer")
        return None
    version, counter = _next_version(old, peer, now)
    main = {
        b"path": list(parts), b"type": 2, b"state": 1,
        b"perm": perm, b"mtime": now if mtime is None else mtime,
        b"time": version, b"otime": counter, b"owner": peer, b"write_times": 1,
    }
    return _sign_manifest(signing, main, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)


def _build_symlink_manifest(
    signing, peer, parts, target, previous, *, now, replace=False, enc_key=None, hash_fn=sha, sign_raw=False,
):
    if not safe_symlink_target(target):
        raise ValueError("Symbolic link target must be a relative path without NUL bytes")
    old = _logical_previous(previous, enc_key)
    if old is not None and old[b"state"] == 1:
        if old[b"type"] == 3 and old.get(b"link") == target:
            return None
        if not replace:
            raise ValueError("The requested name already exists in the original share")
    version, counter = _next_version(old, peer, now)
    main = {
        b"path": list(parts), b"type": 3, b"state": 1, b"link": target,
        b"time": version, b"otime": counter, b"owner": peer, b"write_times": 1,
    }
    return _sign_manifest(signing, main, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)


def _build_xattr_manifest(
    signing, peer, parts, value, info, previous, *, now, enc_key=None, hash_fn=sha, digest_size=20, sign_raw=False,
):
    old = _logical_previous(previous, enc_key)
    count = len(info[b"pieces"]) // digest_size
    content_hash = encrypted_meta_hash(info) if enc_key is not None else hash_fn(info[b"pieces"])
    if (
        old is not None and old[b"state"] == 1 and old[b"type"] == 5
        and old.get(b"hash") == content_hash and previous.get(b"have", 0) == count
    ):
        return None
    version, counter = _next_version(old, peer, now)
    main = {
        b"path": list(parts), b"type": 5, b"state": 1, b"size": len(value),
        b"hash": content_hash, b"npieces": count,
        b"time": version, b"otime": counter, b"owner": peer,
    }
    return _sign_manifest(signing, main, have=count, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)


def _session_root(tree_entries, *, enc_key, plain_manifest, hash_fn, digest_size):
    if not plain_manifest or enc_key is None:
        return Tree(tree_entries, hash_fn=hash_fn, digest_size=digest_size).root
    plain_entries = {}
    for entry in tree_entries.values():
        main = entry[b"main"]
        plain_main = decrypt_manifest_main(main, enc_key) if b"epart" in main else main
        plain_entries[tuple(plain_main[b"path"])] = {**entry, b"main": plain_main}
    return Tree(plain_entries, hash_fn=hash_fn, digest_size=digest_size).root


def _send_manifests(tunnel, state, manifests, *, enc_key=None):
    if enc_key is not None and getattr(tunnel, "full_encryption_auth", False):
        manifests = [
            {**entry, b"main": decrypt_manifest_main(entry[b"main"], enc_key)}
            if b"epart" in entry[b"main"] else entry
            for entry in manifests
        ]
    for start in range(0, len(manifests), MANIFEST_BATCH_SIZE):
        tunnel.message(state, {b"m": b"files", b"files": manifests[start:start + MANIFEST_BATCH_SIZE]})


def publish(
    wire, address, port, key, name, data, *, replace=False, peer_id=None, perm=None, mtime=None,
):
    material = StandardKey(key)
    if material.signer is None:
        raise ValueError("Publishing requires a read/write A, D, G, or M share key")
    parts = safe_path(name)
    length = data_size(data)
    if length < 0:
        raise ValueError("Expected nonnegative file data")

    tunnel = Tunnel(wire, address, port, material, peer_id=peer_id)
    return _publish_on_tunnel(tunnel, material, parts, data, length, replace=replace, perm=perm, mtime=mtime)


def _publish_on_tunnel(tunnel, material, parts, data, length, *, replace=False, perm=None, mtime=None):
    if material.signer is None or tunnel.share != material.share:
        raise ValueError("Publishing requires the authenticated writable share")
    signing, public, password, enc_key = material.signer, material.public, material.password, material.enc_key
    hash_fn, digest_size, sign_raw = material.hash_fn, material.digest_size, material.sign_raw
    wire_path = _wire_parts(parts, enc_key)

    preflight, verifier, remote_root = open_state(
        tunnel, public, password, bytes(digest_size), verify_public=material.verify_public,
    )
    children = node_children(tunnel, preflight, (), remote_root, hash_fn=hash_fn, digest_size=digest_size)
    plain_manifest = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    existing = _inspect_remote_branch(
        tunnel, preflight, verifier, children, parts[0] if plain_manifest else wire_path[0],
        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw, enc_key=enc_key,
    )
    tunnel.mux(4, preflight)

    now = int(time.time())
    manifests = []
    tree_entries = dict(existing)
    for depth in range(1, len(parts)):
        parent = parts[:depth]
        w_parent = wire_path[:depth]
        dir_manifest = _build_dir_manifest(
            signing, tunnel.peer, parent, existing.get(w_parent),
            now=now, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
        )
        if dir_manifest is not None:
            manifests.append(dir_manifest)
            tree_entries[w_parent] = dir_manifest

    info = None
    if length > 0:
        if enc_key is not None or not isinstance(data, FileSource):
            info = metadata(data, enc_key=enc_key, hash_fn=hash_fn)
        else:
            info = data.metadata(hash_fn=hash_fn)
    file_manifest = _build_file_manifest(
        signing, tunnel.peer, parts, length, info, existing.get(wire_path),
        now=now, perm=perm, mtime=mtime, replace=replace, enc_key=enc_key,
        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw,
    )
    if file_manifest is None:
        return False
    manifests.append(file_manifest)
    tree_entries[wire_path] = file_manifest

    local_root = _session_root(
        tree_entries, enc_key=enc_key, plain_manifest=plain_manifest,
        hash_fn=hash_fn, digest_size=digest_size,
    )
    state, _, _ = open_state(
        tunnel, public, password, local_root, verify_public=material.verify_public,
    )
    _send_manifests(tunnel, state, manifests, enc_key=enc_key)
    print("Sent signed files on the merge substream", flush=True)
    if length > 0:
        serve_file(
            tunnel, b"/".join(wire_path), file_manifest, _wrap_payload(data, info, enc_key), info,
            hash_fn=hash_fn, digest_size=digest_size, enc_key=enc_key,
        )
    tunnel.mux(4, state)
    return True


def publish_symlink(wire, address, port, key, name, target, *, replace=False, peer_id=None):
    """Publish a relative symbolic link (`type=3`) at a root or nested path."""
    material = StandardKey(key)
    if material.signer is None:
        raise ValueError("Publishing requires a read/write A, D, G, or M share key")
    parts = safe_path(name)
    if not safe_symlink_target(target):
        raise ValueError("Symbolic link target must be a relative path without NUL bytes")

    signing, public, password, enc_key = material.signer, material.public, material.password, material.enc_key
    hash_fn, digest_size, sign_raw = material.hash_fn, material.digest_size, material.sign_raw
    wire_path = _wire_parts(parts, enc_key)
    tunnel = Tunnel(wire, address, port, material, peer_id=peer_id)

    preflight, verifier, remote_root = open_state(
        tunnel, public, password, bytes(digest_size), verify_public=material.verify_public,
    )
    children = node_children(tunnel, preflight, (), remote_root, hash_fn=hash_fn, digest_size=digest_size)
    plain_manifest = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    existing = _inspect_remote_branch(
        tunnel, preflight, verifier, children, parts[0] if plain_manifest else wire_path[0],
        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw, enc_key=enc_key,
    )
    tunnel.mux(4, preflight)

    now = int(time.time())
    manifests = []
    tree_entries = dict(existing)
    for depth in range(1, len(parts)):
        parent = parts[:depth]
        w_parent = wire_path[:depth]
        dir_manifest = _build_dir_manifest(
            signing, tunnel.peer, parent, existing.get(w_parent),
            now=now, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
        )
        if dir_manifest is not None:
            manifests.append(dir_manifest)
            tree_entries[w_parent] = dir_manifest

    link_manifest = _build_symlink_manifest(
        signing, tunnel.peer, parts, target, existing.get(wire_path),
        now=now, replace=replace, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
    )
    if link_manifest is None:
        return False
    manifests.append(link_manifest)
    tree_entries[wire_path] = link_manifest

    local_root = _session_root(
        tree_entries, enc_key=enc_key, plain_manifest=plain_manifest,
        hash_fn=hash_fn, digest_size=digest_size,
    )
    state, _, _ = open_state(
        tunnel, public, password, local_root, verify_public=material.verify_public,
    )
    _send_manifests(tunnel, state, manifests, enc_key=enc_key)
    print("Sent signed symlink on the merge substream", flush=True)
    tunnel.mux(4, state)
    return True


def _confirm_publish_window(tunnel, material, local_root, manifests):
    """Fence a one-shot offer with the receiver's verified signed snapshot."""
    expected = {tuple(entry[b"main"][b"path"]): entry[b"sig"] for entry in manifests}
    plain_manifest = material.enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    tops = {
        tuple(decrypt_manifest_main(entry[b"main"], material.enc_key)[b"path"])[0]
        if plain_manifest else path[0]
        for path, entry in ((tuple(e[b"main"][b"path"]), e) for e in manifests)
    }
    deadline = time.monotonic() + PUBLISH_OFFER_IDLE
    best = 0
    while True:
        channel = None
        try:
            channel, verifier, remote_root = open_state(
                tunnel, material.public, material.password, local_root,
                verify_public=material.verify_public,
            )
            children = node_children(
                tunnel, channel, (), remote_root,
                hash_fn=material.hash_fn, digest_size=material.digest_size,
            )
            observed = {}
            for top in tops:
                observed.update(_inspect_remote_branch(
                    tunnel, channel, verifier, children, top,
                    hash_fn=material.hash_fn, digest_size=material.digest_size,
                    sign_raw=material.sign_raw, enc_key=material.enc_key,
                ))
        except SubstreamClosed:
            # A native peer may close a state probe while applying the previous
            # metadata-only page. Retry within the same idle budget.
            observed = {}
        finally:
            if channel is not None:
                tunnel.mux(4, channel)
        confirmed = sum(observed.get(path, {}).get(b"sig") == sig for path, sig in expected.items())
        if confirmed == len(expected):
            return
        if confirmed > best:
            best = confirmed
            deadline = time.monotonic() + PUBLISH_OFFER_IDLE
        if time.monotonic() >= deadline:
            raise TimeoutError("Remote peer did not commit the signed publish window")
        time.sleep(PUBLISH_OFFER_POLL)


def _publish_directory_windows(wire_factory, address, port, peer_id, material, local_root, manifests, to_serve):
    # Like the Rust one-shot publisher, send exactly one bounded offer per
    # state channel: some peers consume only the first files message.
    # Use independent authenticated transports for directory offer windows:
    # unlike the daemon's multiplexed state responder, this one-shot client
    # does not serve a reciprocal reconciliation while fencing a window.
    # Keep the signing peer ID stable across transports.
    by_path = {tuple(item[1][b"main"][b"path"]): item for item in to_serve}
    for start in range(0, len(manifests), PUBLISH_OFFER_PAGE):
        window = manifests[start:start + PUBLISH_OFFER_PAGE]
        with wire_factory() as wire:
            tunnel = Tunnel(wire, address, port, material, peer_id=peer_id)
            channel, _, _ = open_state(
                tunnel, material.public, material.password, local_root,
                verify_public=material.verify_public,
            )
            items = [by_path[path] for entry in window
                     if (path := tuple(entry[b"main"][b"path"])) in by_path]
            try:
                _send_manifests(tunnel, channel, window, enc_key=material.enc_key)
                if items:
                    serve_files(
                        tunnel, items, hash_fn=material.hash_fn, digest_size=material.digest_size,
                        enc_key=material.enc_key,
                    )
            finally:
                tunnel.mux(4, channel)
            if len(manifests) > PUBLISH_OFFER_PAGE:
                if not items:
                    time.sleep(PUBLISH_OFFER_POLL)
                # Fence each page before advancing; the final snapshot confirms
                # all signed changes, not merely the last page.
                _confirm_publish_window(tunnel, material, local_root,
                                        manifests if start + len(window) == len(manifests) else window)


def publish_directory(
    wire_factory, address, port, key, source_dir, *,
    remote_path=None, replace=False, peer_id=None,
    ignore_symlinks=False, sync_extended_attributes=True,
):
    """Publish a local directory tree (including nested dirs, symlinks, xattrs, empty and large files)."""
    material = StandardKey(key)
    if material.signer is None:
        raise ValueError("Publishing requires a read/write A, D, G, or M share key")
    source_dir = Path(source_dir)
    if source_dir.is_symlink() or not source_dir.is_dir():
        raise ValueError("Expected a local directory to publish")
    base_parts = safe_path(source_dir.name if remote_path is None else remote_path)
    stream_rules = StreamRules.read(source_dir) if sync_extended_attributes else StreamRules()

    dir_entries = [(base_parts, source_dir)]
    file_entries = []
    symlink_entries = []
    xattr_entries = []
    for root, dirs, files in os.walk(source_dir):
        root_path = Path(root)
        rel = root_path.relative_to(source_dir)
        rel_parts = tuple(os.fsencode(part) for part in rel.parts)
        kept_dirs = []
        for dirname in sorted(dirs):
            if dirname == ".sync":
                continue
            dpath = root_path / dirname
            part = os.fsencode(dirname)
            if not safe_name(part):
                raise ValueError(f"Unsupported directory name: {dirname!r}")
            if dpath.is_symlink():
                if not ignore_symlinks:
                    target = os.readlink(os.fsencode(dpath))
                    if safe_symlink_target(target):
                        symlink_entries.append((base_parts + rel_parts + (part,), target))
                continue
            kept_dirs.append(dirname)
            dir_entries.append((base_parts + rel_parts + (part,), dpath))
        dirs[:] = kept_dirs
        for filename in sorted(files):
            fpath = root_path / filename
            part = os.fsencode(filename)
            if not safe_name(part):
                raise ValueError(f"Unsupported file name: {filename!r}")
            if fpath.is_symlink():
                if not ignore_symlinks:
                    target = os.readlink(os.fsencode(fpath))
                    if safe_symlink_target(target):
                        symlink_entries.append((base_parts + rel_parts + (part,), target))
                continue
            if not fpath.is_file() or read_marker(source_dir, rel_parts + (part,)) is not None:
                continue
            file_parts = base_parts + rel_parts + (part,)
            file_entries.append((file_parts, fpath))
            if stream_rules:
                for attr_name, attr_val in sorted(list_xattrs(fpath, stream_rules).items()):
                    xattr_entries.append((file_parts + (attr_name,), attr_val))

    signing, public, password, enc_key = material.signer, material.public, material.password, material.enc_key
    hash_fn, digest_size, sign_raw = material.hash_fn, material.digest_size, material.sign_raw
    wire_base = _wire_parts(base_parts, enc_key)
    with wire_factory() as wire:
        tunnel = Tunnel(wire, address, port, material, peer_id=peer_id)

        preflight, verifier, remote_root = open_state(
            tunnel, public, password, bytes(digest_size), verify_public=material.verify_public,
        )
        children = node_children(tunnel, preflight, (), remote_root, hash_fn=hash_fn, digest_size=digest_size)
        plain_manifest = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
        existing = _inspect_remote_branch(
            tunnel, preflight, verifier, children, base_parts[0] if plain_manifest else wire_base[0],
            hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw, enc_key=enc_key,
        )
        tunnel.mux(4, preflight)
        publication_peer = tunnel.peer

    now = int(time.time())
    manifests = []
    tree_entries = dict(existing)
    for depth in range(1, len(base_parts)):
        parent = base_parts[:depth]
        w_parent = wire_base[:depth]
        dir_manifest = _build_dir_manifest(
            signing, publication_peer, parent, existing.get(w_parent),
            now=now, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
        )
        if dir_manifest is not None:
            manifests.append(dir_manifest)
            tree_entries[w_parent] = dir_manifest

    for parts, dpath in dir_entries:
        st = dpath.stat()
        w_parts = _wire_parts(parts, enc_key)
        dir_manifest = _build_dir_manifest(
            signing, publication_peer, parts, existing.get(w_parts),
            now=now, perm=st.st_mode & 0o777, mtime=int(st.st_mtime),
            enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
        )
        if dir_manifest is not None:
            manifests.append(dir_manifest)
            tree_entries[w_parts] = dir_manifest

    for parts, target in symlink_entries:
        w_parts = _wire_parts(parts, enc_key)
        link_manifest = _build_symlink_manifest(
            signing, publication_peer, parts, target, existing.get(w_parts),
            now=now, replace=replace, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw,
        )
        if link_manifest is not None:
            manifests.append(link_manifest)
            tree_entries[w_parts] = link_manifest

    with ExitStack() as stack:
        to_serve = []
        for parts, fpath in file_entries:
            st = fpath.stat()
            length = st.st_size
            perm = st.st_mode & 0o777
            mtime = int(st.st_mtime)
            info = None
            payload = b""
            if length > 0:
                if length <= V3_MAX_SIZE:
                    payload = fpath.read_bytes()
                    info = metadata(payload, enc_key=enc_key, hash_fn=hash_fn)
                else:
                    handle = stack.enter_context(fpath.open("rb"))
                    payload = FileSource(handle)
                    info = metadata(payload, enc_key=enc_key, hash_fn=hash_fn) if enc_key is not None else payload.metadata(hash_fn=hash_fn)
            w_parts = _wire_parts(parts, enc_key)
            file_manifest = _build_file_manifest(
                signing, publication_peer, parts, length, info, existing.get(w_parts),
                now=now, perm=perm, mtime=mtime, replace=replace, enc_key=enc_key,
                hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw,
            )
            if file_manifest is not None:
                manifests.append(file_manifest)
                tree_entries[w_parts] = file_manifest
                if length > 0:
                    to_serve.append((b"/".join(w_parts), file_manifest, _wrap_payload(payload, info, enc_key), info))

        for parts, attr_val in xattr_entries:
            info = metadata(attr_val, enc_key=enc_key, hash_fn=hash_fn)
            w_parts = _wire_parts(parts, enc_key)
            xattr_manifest = _build_xattr_manifest(
                signing, publication_peer, parts, attr_val, info, existing.get(w_parts),
                now=now, enc_key=enc_key, hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw,
            )
            if xattr_manifest is not None:
                manifests.append(xattr_manifest)
                tree_entries[w_parts] = xattr_manifest
                to_serve.append((b"/".join(w_parts), xattr_manifest, _wrap_payload(attr_val, info, enc_key), info))

        if not manifests:
            return 0
        local_root = _session_root(
            tree_entries, enc_key=enc_key, plain_manifest=plain_manifest,
            hash_fn=hash_fn, digest_size=digest_size,
        )
        _publish_directory_windows(wire_factory, address, port, publication_peer, material, local_root, manifests, to_serve)
        print(f"Sent {len(manifests)} signed manifest(s) on the merge substream", flush=True)
        return len(manifests)


def delete_remote(wire, address, port, key, remote_path, *, recursive=False, peer_id=None):
    """Publish signed `state=2` deletion tombstones for a live remote file or directory."""
    material = StandardKey(key)
    if material.signer is None:
        raise ValueError("Deleting requires a read/write A, D, G, or M share key")
    parts = safe_path(remote_path)
    signing, public, password, enc_key = material.signer, material.public, material.password, material.enc_key
    hash_fn, digest_size, sign_raw = material.hash_fn, material.digest_size, material.sign_raw
    wire_parts = _wire_parts(parts, enc_key)
    tunnel = Tunnel(wire, address, port, material, peer_id=peer_id)

    preflight, verifier, remote_root = open_state(
        tunnel, public, password, bytes(digest_size), verify_public=material.verify_public,
    )
    children = node_children(tunnel, preflight, (), remote_root, hash_fn=hash_fn, digest_size=digest_size)
    plain_manifest = enc_key is not None and getattr(tunnel, "full_encryption_auth", False)
    existing = _inspect_remote_branch(
        tunnel, preflight, verifier, children, parts[0] if plain_manifest else wire_parts[0],
        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw, enc_key=enc_key,
    )
    tunnel.mux(4, preflight)

    target = existing.get(wire_parts)
    if target is None or target[b"main"][b"state"] != 1:
        raise ValueError("Remote path does not exist as a live entry")

    live_targets = []
    target_logical = _logical_previous(target, enc_key)
    target_type = target_logical[b"type"]
    if target_type == 2:
        descendants = [
            (path, entry) for path, entry in existing.items()
            if len(path) > len(wire_parts) and path[:len(wire_parts)] == wire_parts
            and entry[b"main"][b"state"] == 1
        ]
        if descendants and not recursive:
            raise ValueError("Remote directory is not empty; pass recursive=True to delete its contents")
        live_targets.extend(sorted(descendants, key=lambda item: len(item[0]), reverse=True))
    elif target_type == 1:
        xattr_children = [
            (path, entry) for path, entry in existing.items()
            if len(path) == len(wire_parts) + 1 and path[:-1] == wire_parts
            and entry[b"main"][b"state"] == 1 and entry[b"main"][b"type"] == 5
        ]
        live_targets.extend(sorted(xattr_children, key=lambda item: item[0]))
    live_targets.append((wire_parts, target))

    now = int(time.time())
    tombstones = []
    tree_entries = dict(existing)
    for path, entry in live_targets:
        old = _logical_previous(entry, enc_key)
        version, counter = _next_version(old, tunnel.peer, now)
        main = {
            **old, b"state": 2, b"time": version, b"otime": counter, b"owner": tunnel.peer,
        }
        manifest = _sign_manifest(signing, main, enc_key=enc_key, hash_fn=hash_fn, sign_raw=sign_raw)
        tombstones.append(manifest)
        tree_entries[path] = manifest

    local_root = _session_root(
        tree_entries, enc_key=enc_key, plain_manifest=plain_manifest,
        hash_fn=hash_fn, digest_size=digest_size,
    )
    state, _, _ = open_state(
        tunnel, public, password, local_root, verify_public=material.verify_public,
    )
    _send_manifests(tunnel, state, tombstones, enc_key=enc_key)
    print(f"Sent {len(tombstones)} signed tombstone(s) on the merge substream", flush=True)
    tunnel.mux(4, state)
    return len(tombstones)
