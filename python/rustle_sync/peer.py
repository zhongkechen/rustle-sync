# SPDX-License-Identifier: MPL-2.0

"""Standard-share sessions for listening and scheduled peer reconciliation."""

import base64
from collections import deque
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from ipaddress import ip_address
import logging
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .advanced import AdvancedKey
from .bandwidth import record_content
from .codec import decode, encode, sha, uint
from .download import download_file
from .encrypted import decrypt_file_data, decrypt_manifest_main, encrypt_manifest_main, encrypt_path
from .filesystem import (
    apply_metadata, destination, directory_mtime, install_chunks, manifest_mode, safe_name, validate_metadata,
)
from .index import disk_stamp, idle_poll_seconds
from .posix_acl import resolve_acl
from .manifest import (
    FILE_PAGE, MAX_NODE_CHILDREN, MAX_NODE_OFFSET, MAX_QUERY_PATHS,
    DiffBudget, MAX_MANIFEST_ENTRIES, ManifestBudget, availability_bits, availability_counts, diff_node,
    manifest_entries, node_children,
)
from .protocol import (
    AdvancedAccessRevoked,
    DEFAULT_COMPRESS_DELAY_SIZE, DEFAULT_COMPRESS_DELAY_TIME,
    MAX_RECORD, OPERATION_TIMEOUT, VERSION, SocketWire, StandardKey, Tunnel, decode_record_sized, open_state, socket_io,
)
from .publish import V2, V3, V2Upload, v3_reply
from .resume import download_v2, download_v2_bytes
from .socket_wait import wait_readable
from .tree import ManifestCursor, Tree, is_sync_path, newer

log = logging.getLogger(__name__)


def block(buffer):
    if len(buffer) < 4:
        return None
    size = uint(buffer[:4])
    if size > MAX_RECORD:
        raise ValueError("Substream record exceeds the size limit")
    if len(buffer) < size + 4:
        return None
    payload = bytes(buffer[4:4 + size])
    del buffer[:4 + size]
    return payload


def entry_path(entry, *, digest_size=20):
    main = entry[b"main"]
    path = tuple(main[b"path"])
    if not 1 <= len(path) <= 32 or any(not safe_name(part) for part in path):
        raise ValueError("Invalid path in the peer manifest")
    entry_type = main[b"type"]
    validate_metadata(main.get(b"perm"), main.get(b"mtime"))
    if (main[b"state"] not in (1, 2) or entry_type not in (1, 2, 3, 5)
            or len(main[b"owner"]) != 20 or len(entry[b"sig"]) != 64):
        raise ValueError("Invalid signed entry")
    # Signed snapshots can include a reserved root_acl_entry with an empty
    # target or a link we cannot safely install (e.g. an absolute path).
    # Keep them in the verified tree; Folder.apply enforces the local policy
    # without preventing safe siblings from syncing.
    if entry_type == 3 and not isinstance(main.get(b"link"), bytes):
        raise ValueError("Invalid symbolic link manifest")
    if entry_type == 5 and len(path) < 2:
        raise ValueError("Invalid extended attribute path")
    if not all(isinstance(number, int) and 0 <= number < 2**63 for number in (
        main[b"time"], main.get(b"mtime", 0), main.get(b"otime", 0), main.get(b"size", 0),
    )):
        raise ValueError("Invalid version or size")
    if entry_type in (1, 5) and main.get(b"size", 0) and (
        len(main[b"hash"]) != digest_size or not 0 < main[b"npieces"] < 2**32
    ):
        raise ValueError("Invalid signed content metadata")
    if main[b"state"] == 1 and entry_type in (1, 5) and main.get(b"size", 0):
        available = entry.get(b"have", 0)
        if not isinstance(available, int) or not 0 <= available <= main[b"npieces"]:
            raise ValueError("Invalid advertised piece count")
    return path


def apply_order(entry):
    main = entry[b"main"]
    path = tuple(main[b"path"])
    entry_type = main[b"type"]
    if main[b"state"] == 2:
        return (3 if entry_type == 5 else 4), -len(path), path
    if entry_type == 2:
        return 0, len(path), path
    if entry_type == 5:
        return 2, len(path), path
    return 1, len(path), path


def request_size(rate, maximum):
    return min(maximum, rate * 2048) if rate > 0 else maximum


@dataclass
class Channel:
    kind: str = ""
    buffer: bytearray = field(default_factory=bytearray)
    tree: Tree | None = None
    seen_identity: bool = False
    same_root: bool = False
    manifest: ManifestCursor | None = None
    upload: V2Upload | None = None
    sent_v3: bool = False
    path: tuple = ()
    resources: ExitStack = field(default_factory=ExitStack)


# These bounds apply to unsolicited file offers, not requested manifest pages.
# Keep the limits aligned with PendingOffers in rust/src/peer.rs.
MAX_OFFER_PAGE = 512
MAX_PENDING_OFFER_ENTRIES = 2048
MAX_PENDING_OFFER_BYTES = MAX_RECORD * 8


class PendingOffers:
    def __init__(self):
        self.batches = deque()
        self.entries = 0
        self.bytes = 0

    def check_capacity(self, entries, size):
        if (entries > MAX_PENDING_OFFER_ENTRIES - self.entries
                or size > MAX_PENDING_OFFER_BYTES - self.bytes):
            raise ValueError("Too many pending offer entries or bytes")

    def push(self, verifier, entries, size):
        self.check_capacity(len(entries), size)
        if entries:
            self.batches.append((verifier, entries, size))
            self.entries += len(entries)
            self.bytes += size

    def pop(self):
        verifier, entries, size = self.batches.popleft()
        self.entries -= len(entries)
        self.bytes -= size
        return verifier, entries

    def __bool__(self):
        return bool(self.batches)


def _wire_to_session_entry(key, entry, plain_manifest):
    if not plain_manifest:
        return entry
    return {**entry, b"main": decrypt_manifest_main(entry[b"main"], key.enc_key)}


def _session_to_wire_entry(key, entry, plain_manifest):
    if not plain_manifest:
        return entry
    main = entry[b"main"]
    if b"epart" in main:
        raise ValueError("Plaintext D/E session offer must not contain epart")
    return {**entry, b"main": encrypt_manifest_main(main, key.enc_key)}


def _verify_session_entry(key, verifier, entry, plain_manifest):
    if plain_manifest:
        wire_entry = _session_to_wire_entry(key, entry, True)
        key.verify_manifest(verifier, wire_entry[b"sig"], wire_entry[b"main"])
        return wire_entry
    key.verify_manifest(verifier, entry[b"sig"], entry[b"main"])
    if key.encrypted and not isinstance(entry[b"main"].get(b"epart"), bytes):
        raise ValueError("Encrypted share offer is missing epart")
    return entry


def _session_tree(key, wire_tree, plain_manifest):
    if not plain_manifest:
        return wire_tree
    plain_entries = {}
    plain_partials = {}
    plain_unselected = set()
    for wire_path, entry in wire_tree.entries.items():
        plain = _wire_to_session_entry(key, entry, True)
        plain_path = tuple(plain[b"main"][b"path"])
        plain_entries[plain_path] = plain
        if wire_path in wire_tree.partials:
            plain_partials[plain_path] = wire_tree.partials[wire_path]
        if wire_path in wire_tree.unselected:
            plain_unselected.add(plain_path)
    return Tree(
        plain_entries, plain_partials, unselected=plain_unselected,
        hash_fn=key.hash_fn, digest_size=key.digest_size,
    )


def _session_tree_to_wire_tree(key, session_tree, plain_manifest):
    if not plain_manifest:
        return session_tree
    wire_entries = {}
    for entry in session_tree.entries.values():
        wire = _session_to_wire_entry(key, entry, True)
        wire_entries[tuple(wire[b"main"][b"path"])] = wire
    return Tree(wire_entries, hash_fn=key.hash_fn, digest_size=key.digest_size)


class PeerSession:
    def __init__(self, tunnel, folder, name, *, incoming, max_time_diff=0):
        self.tunnel = tunnel
        self.folder = folder
        self.config = folder.config
        self.name = name
        self.incoming = incoming
        self.reconciling = False
        self.reconcile_deferred = False
        self.max_time_diff = max_time_diff
        self.advanced = folder.key if isinstance(folder.key, AdvancedKey) else None
        self.refresh_tree()
        self.channels = {}
        self.served = set()
        # A validated folder cache is useful data, not proof a fresh
        # authenticated tunnel has exchanged the peer's summary.
        self.seen_remote_availability = None
        self.offers = PendingOffers()
        self.tunnel.on_unmatched = self.frame
        self.tunnel.extra_buffered = self.buffered_bytes

    def __enter__(self):
        self.folder.peer_session_started(self.tunnel.remote_peer)
        return self

    def __exit__(self, *_):
        try:
            self.tunnel.on_unmatched = None
            self.tunnel.extra_buffered = None
            for channel in self.channels.values():
                channel.resources.close()
        finally:
            self.folder.peer_session_finished(self.tunnel.remote_peer)

    def buffered_bytes(self):
        return sum(len(channel.buffer) for channel in self.channels.values())

    def peer_record(self):
        return {b"m": b"id", b"peer": self.tunnel.peer, b"name": self.name, b"share": self.tunnel.share,
                b"pk": self.folder.public or bytes(32), b"v": VERSION, b"tags": []}

    def remember_identity(self, record):
        self.folder.remember_peer_name(self.tunnel.remote_peer.hex(), record.get(b"name"))

    def refresh_tree(self):
        plain_manifest = (
            self.folder.key.encrypted
            and getattr(self.tunnel, "full_encryption_auth", False)
            and self.folder.key.enc_key is not None
        )
        self.plain_manifest = plain_manifest
        self.wire_tree = self.folder.tree(allow_upload=self.tunnel.wire.content_limit(uploading=True) != 0)
        self.tree = _session_tree(self.folder.key, self.wire_tree, plain_manifest)

    def receive(self, *, deadline=None, yield_heartbeat=False):
        if self.folder.config != self.config:
            raise EOFError("Folder settings changed")
        self.frame(*self.tunnel.read_frame(deadline=deadline, yield_heartbeat=yield_heartbeat))

    def mark_last_sync(self):
        # The responder in a one-shot outbound reconcile usually never
        # reaches its own reconcile poll before the initiator disconnects,
        # so serving state is its evidence of a completed sync exchange.
        with self.folder.lock:
            self.folder.last_sync = int(time.time())

    def apply_offers(self):
        while self.offers:
            verifier, entries = self.offers.pop()
            apply_entries(self.folder, self.tunnel, verifier, entries)
            self.refresh_tree()

    def frame(self, opcode, channel_id, payload):
        if self.advanced is not None and (self.advanced.revoked or not self.advanced.active(self.advanced.user)):
            raise EOFError("Local advanced membership is revoked")
        if opcode == 1:
            if channel_id in self.channels or len(self.channels) >= 32:
                self.tunnel.mux(4, channel_id)
                return
            self.channels[channel_id] = Channel()
            self.tunnel.mux(2, channel_id)
        elif opcode == 4:
            channel = self.channels.pop(channel_id, None)
            if channel is not None:
                if channel.sent_v3 or channel.upload is not None:
                    self.served.add(channel.path)
                channel.resources.close()
        elif opcode == 3 and channel_id in self.channels:
            channel = self.channels[channel_id]
            self.tunnel.append_substream(channel.buffer, payload)
            self.process(channel_id, channel)

    def process(self, channel_id, channel):
        if not channel.kind and channel.buffer:
            if channel.buffer[0] == 19:
                if len(channel.buffer) < len(V2) + 4:
                    return
                magic = bytes(channel.buffer[:len(V2)])
                if magic not in (V2, V3):
                    raise ValueError("Unknown file substream protocol")
                size = uint(channel.buffer[len(V2):len(V2) + 4])
                if not 0 < size <= 4096:
                    raise ValueError("Invalid file login length")
                end = len(V2) + 4 + size
                if len(channel.buffer) < end:
                    return
                login = decode(bytes(channel.buffer[len(V2) + 4:end]))
                del channel.buffer[:end]
                try:
                    self.start_upload(channel_id, channel, magic, login)
                except (ValueError, OSError, KeyError, TypeError):
                    channel.resources.close()
                    self.channels.pop(channel_id, None)
                    self.tunnel.mux(4, channel_id)
                    return
            else:
                channel.kind = "state"
        while (packet := block(channel.buffer)) is not None:
            if channel.upload is not None:
                channel.upload.packet(packet)
            elif channel.kind == "state":
                message, size = decode_record_sized(packet)
                self.state(channel_id, channel, message, size)
                if channel_id not in self.channels:
                    return

    def unchanged_selective_notice(self, message):
        folder = self.folder
        if not folder.config.selective or not isinstance(folder.key, StandardKey) or folder.key.kind != "B":
            return False
        try:
            root, digest = message[b"tree_hash"], message[b"have_pieces_hash"]
            cached = folder.peer_bitlist(self.tunnel.remote_peer, root)
            if cached is None or cached[0] != digest:
                return False
            tree = folder.tree(allow_upload=self.tunnel.wire.content_limit(uploading=True) != 0)
            if tree.root != root:
                return False
            previous, settled, _ = folder.availability_checkpoint(self.tunnel.remote_peer, root)
            return previous == digest and settled == tree.availability()[0] and folder.selective_idle(tree)
        except (ValueError, OSError, KeyError, TypeError):
            return False

    def start_upload(self, channel_id, channel, magic, login):
        limit = self.tunnel.wire.content_limit(uploading=True)
        if limit == 0:
            raise ValueError("File uploads are paused")
        plain_encrypted = (
            self.folder.key.encrypted
            and getattr(self.tunnel, "full_encryption_auth", False)
            and self.folder.key.enc_key is not None
        )
        if magic == V3 and self.folder.key.encrypted and not plain_encrypted:
            raise ValueError("Encrypted sessions do not support direct torrents")
        if isinstance(self.folder.key, AdvancedKey) and not self.folder.key.active(
            self.tunnel.wire.sock.advanced_user
        ):
            raise EOFError("Advanced peer access was revoked")
        requested = tuple(login[b"f"].split(b"/"))
        if not is_sync_path(requested):
            raise ValueError("Invalid requested file path")
        if plain_encrypted:
            path = encrypt_path(requested, self.folder.key.enc_key)
        else:
            path = requested
        entry = self.wire_tree.entries[path]
        main = entry[b"main"]
        expected = {
            b"f": b"/".join(requested), b"sig": entry[b"sig"],
            b"i": self.folder.key.hash_fn(self.tunnel.share + b"\0".join(path) + main[b"hash"]),
        }
        modern = {**expected, b"p": self.tunnel.remote_peer, b"s": self.tunnel.share}
        if login != modern and (magic == V3 or login != expected):
            raise ValueError("File login differs from the signed version")
        channel.path = path
        channel.kind = "upload"
        source, info, pieces = channel.resources.enter_context(self.folder.source(path, entry[b"sig"]))
        if magic == V3:
            if pieces is not None:
                raise ValueError("Partial sources require a v2 data stream")
            reply = v3_reply(source, info)
            if plain_encrypted:
                reply = {
                    b"data": decrypt_file_data(reply[b"data"], info, self.folder.key.enc_key),
                    b"meta": reply[b"meta"],
                }
            self.tunnel.message(channel_id, reply)
            record_content(self.tunnel, len(reply[b"data"]), uploading=True)
            channel.sent_v3 = True
            channel.resources.close()
        else:
            channel.upload = V2Upload(
                self.tunnel, channel_id, login, source, info, pieces,
                max_request=request_size(limit, 131072), digest_size=self.folder.key.digest_size,
                plain_enc_key=self.folder.key.enc_key if plain_encrypted else None,
            )

    def state(self, channel_id, channel, message, record_size):
        kind = message.get(b"m")
        send = self.tunnel.message
        if kind == b"id":
            if message[b"peer"] != self.tunnel.remote_peer or message[b"share"] != self.tunnel.share:
                raise ValueError("Peer identity differs from the authenticated tunnel")
            if self.advanced is None:
                if b"pk" in message:
                    self.folder.remember_public(message[b"pk"])
                elif not self.folder.key.verify_public(self.folder.public):
                    raise ValueError("Missing verified share public key")
            self.remember_identity(message)
            channel.seen_identity = True
            send(channel_id, self.peer_record())
        elif kind == b"get_root":
            now = int(time.time())
            remote_time = message.get(b"time")
            if self.max_time_diff > 0 and isinstance(remote_time, int):
                skew = abs(now - remote_time)
                if skew > self.max_time_diff:
                    send(channel_id, {
                        b"m": b"error", b"code": 300,
                        b"message": b"Clock skew exceeds sync_max_time_diff",
                    })
                    raise ValueError(f"Peer clock skew ({skew}s) exceeds sync_max_time_diff ({self.max_time_diff}s)")
            self.refresh_tree()
            # An incoming offer or another channel can refresh the session tree
            # between get_root and the queries for this particular snapshot.
            channel.tree = self.tree
            channel.same_root = message.get(b"hash") == channel.tree.root
            channel.manifest = None
            root = {b"m": b"root", b"hash": channel.tree.root, b"time": now,
                    b"your_time": message.get(b"time", 0), b"extra": {}}
            if self.advanced is not None:
                root[b"acl_hash"] = self.advanced.acl[b"hash"]
            send(channel_id, root)
            self.mark_last_sync()
        elif kind == b"get_acl_nodes" and self.advanced is not None:
            nodes = [{b"id": ident, b"hash": entry[b"hash"]}
                     for ident, entry in self.advanced.entries().items()]
            send(channel_id, {b"m": b"acl_nodes", b"list": nodes})
        elif kind == b"get_acl_entries" and self.advanced is not None:
            entries = self.advanced.entries()
            result = [{b"main": entries[ident][b"main"], b"signature": entries[ident][b"signature"]}
                      for ident in message[b"list"]]
            if len(encode({b"m": b"acl_entries", b"list": result})) > MAX_RECORD:
                raise ValueError("Advanced ACL exceeds the wire record limit")
            send(channel_id, {b"m": b"acl_entries", b"list": result})
        elif kind == b"acl_entries" and self.advanced is not None:
            self.advanced.accept_entries(message[b"list"])
            send(channel_id, {b"m": b"acl_entries_accepted"})
        elif kind == b"get_nodes":
            if self.advanced is not None and not self.advanced.active(self.tunnel.wire.sock.advanced_user):
                raise EOFError("Advanced peer access was revoked")
            tree = channel.tree or self.tree
            paths = message[b"paths"]
            if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_QUERY_PATHS:
                raise ValueError("Invalid directory query count")
            queries = {}
            for query in paths:
                key, offset = (query[b"path"], query.get(b"from", 0)) if isinstance(query, dict) else (query, 0)
                if not isinstance(key, bytes) or key in queries:
                    raise ValueError("Invalid or duplicate directory query")
                if not isinstance(offset, int) or not 0 <= offset <= MAX_NODE_OFFSET:
                    raise ValueError("Invalid directory offset")
                path = tuple(segment for segment in key.split(b"/") if segment)
                queries[key] = path, offset, tree.remaining_children(path, offset)
            # Reserve one child for each nonempty page so every continuing
            # path advances. Empty/exhausted pages consume no child budget.
            pending = sum(available > 0 for _, _, available in queries.values())
            remaining = MAX_NODE_CHILDREN
            nodes = {}
            for key, (path, offset, available) in queries.items():
                if available:
                    pending -= 1
                limit = min(available, remaining - pending)
                nodes[key] = tree.node(path, offset, limit)
                remaining -= len(nodes[key][b"children"])
            send(channel_id, {b"m": b"nodes", b"nodes": nodes})
            self.mark_last_sync()
        elif kind in (b"get_files", b"get_files_next"):
            if self.advanced is not None and not self.advanced.active(self.tunnel.wire.sock.advanced_user):
                raise EOFError("Advanced peer access was revoked")
            if kind == b"get_files":
                paths = message[b"paths"]
                if (not isinstance(paths, list) or len(paths) > MAX_QUERY_PATHS
                        or any(not isinstance(path, bytes) for path in paths)):
                    raise ValueError("Invalid manifest query")
                channel.manifest = (channel.tree or self.tree).manifest_cursor(paths)
            page = channel.manifest.page(FILE_PAGE) if channel.manifest is not None else []
            remaining = channel.manifest.remaining if channel.manifest is not None else 0
            if not remaining:
                channel.manifest = None
            send(channel_id, {b"m": b"files", b"files": page, b"more": remaining})
            self.mark_last_sync()
        elif kind == b"get_have_pieces":
            if self.advanced is not None and not self.advanced.active(self.tunnel.wire.sock.advanced_user):
                raise EOFError("Advanced peer access was revoked")
            availability, bits = (channel.tree or self.tree).availability()
            previous = message.get(b"prev_hash", bytes(self.folder.key.digest_size))
            reverse = previous
            if (channel.seen_identity and channel.same_root and channel.tree is not None
                    and isinstance(self.folder.key, StandardKey) and self.folder.key.kind in ("A", "B")):
                seen = self.seen_remote_availability
                reverse = seen[1] if seen and seen[0] == channel.tree.root else bytes(self.folder.key.digest_size)
            response = {b"m": b"have_pieces", b"hash": availability, b"prev_hash": reverse}
            if bits and availability != message.get(b"prev_hash"):
                response[b"bitlist"] = bits
            send(channel_id, response)
            self.mark_last_sync()
        elif kind == b"state_notify":
            # A notification is only a scheduling hint, never authority.
            if not self.reconciling and not self.unchanged_selective_notice(message):
                self.folder.notify_sync()
            return
        elif kind == b"have_pieces":
            # Reverse availability supplies source hints, never authority.
            if (channel.seen_identity and channel.same_root and channel.tree is not None
                    and isinstance(self.folder.key, StandardKey) and self.folder.key.kind in ("A", "B")):
                try:
                    bits = availability_bits(channel.tree.root, message, hash_fn=self.folder.key.hash_fn,
                                             digest_size=self.folder.key.digest_size)
                    same_root_counts(channel.tree, bits)
                except (ValueError, KeyError, TypeError):
                    pass
                else:
                    self.seen_remote_availability = (channel.tree.root, message[b"hash"])
                    self.folder.remember_peer_bitlist(self.tunnel.remote_peer, channel.tree.root,
                                                      message[b"hash"], bits)
            return
        elif kind == b"files" and self.incoming and (self.advanced is not None or self.folder.public is not None):
            files = message[b"files"]
            if not isinstance(files, list) or len(files) > MAX_OFFER_PAGE:
                raise ValueError("Oversized offer page")
            self.offers.check_capacity(len(files), record_size)
            verifier = self.advanced or Ed25519PublicKey.from_public_bytes(self.folder.public)
            verified_files = []
            for entry in files:
                entry_path(entry, digest_size=self.folder.key.digest_size)
                # Authenticate all ciphertext fields before interpreting encrypted metadata.
                if hasattr(verifier, "verify_manifest_allow_unauthorized"):
                    if not verifier.verify_manifest_allow_unauthorized(entry[b"sig"], entry[b"main"]):
                        continue
                    wire_entry = entry
                else:
                    wire_entry = _verify_session_entry(
                        self.folder.key, verifier, entry, getattr(self, "plain_manifest", False),
                    )
                if self.folder.key.encrypted and self.folder.key.enc_key is not None:
                    self.folder.logical_main(wire_entry[b"main"])
                verified_files.append(wire_entry)
            # File frames can arrive while another transfer holds the folder's receive lock.
            log.debug(
                "Peer offer received: dir=%s entries=%d bytes=%d more=%s",
                "in" if self.incoming else "out",
                len(verified_files),
                record_size,
                message.get(b"more", 0),
            )
            if verified_files:
                self.offers.push(verifier, verified_files, record_size)
            if channel is not None and message.get(b"more", 0) == 0:
                # Native 3.1.3 can leave an outgoing merge channel open (holding
                # FolderController busy) after sending its newer `files` batch;
                # closing the completed substream unblocks subsequent merges.
                channel.resources.close()
                self.channels.pop(channel_id, None)
                self.tunnel.mux(4, channel_id)


def apply_entries(folder, tunnel, verifier, entries):
    hash_fn = folder.key.hash_fn
    digest_size = folder.key.digest_size
    sign_raw = folder.key.sign_raw
    advanced = folder.key if isinstance(folder.key, AdvancedKey) else None

    def still_authorized(entry):
        if advanced is not None:
            if advanced.revoked or not advanced.active(advanced.user):
                raise EOFError("Local advanced membership is revoked")
            advanced.verify_manifest(advanced, entry[b"sig"], entry[b"main"])

    def priority(entry):
        logical = folder.logical_main(entry[b"main"])
        group, depth, path = apply_order({b"main": logical})
        order = (0, logical.get(b"size", 0), -logical.get(b"size", 0), logical[b"time"], -logical[b"time"])
        return group, order[folder.config.transferpriority] if group == 1 else 0, depth, path

    dir_mtimes = []
    remote_live = []
    for entry in entries:
        logical = folder.logical_main(entry[b"main"])
        if logical[b"state"] == 1:
            remote_live.append(tuple(logical[b"path"]))
    # One verified offering's names remain local to this reconciliation even
    # while scanners and other peers work on the same folder.
    remote_live = frozenset(remote_live)
    for entry in sorted(entries, key=priority):
        main = entry[b"main"]
        wire_path = tuple(main[b"path"])
        logical = folder.logical_main(main)
        disk_path = tuple(logical[b"path"])
        limit = tunnel.wire.content_limit(uploading=False)
        if limit == 0 and logical[b"state"] == 1 and logical[b"type"] in (1, 5) and logical.get(b"size", 0):
            continue

        use_v2 = (
            logical[b"state"] == 1 and logical[b"type"] == 1 and logical.get(b"size", 0) > 0
            and entry.get(b"have", 0) > 0
            and not (
                # Direct torrents are not supported by encrypted peer sessions.
                not folder.key.encrypted and limit < 0 and logical[b"size"] <= 1024 * 1024
                and entry.get(b"have") == logical[b"npieces"]
                and (folder.partials.get(wire_path) is None or folder.partials[wire_path].entry[b"sig"] != entry[b"sig"])
            )
        )
        if use_v2:
            eligible = folder.can_download(entry, remote_live=remote_live)
            if eligible is not None:
                config, root = eligible
                cached = download_v2(
                    tunnel, entry, root, None,
                    request_size=request_size(limit, 32768),
                    open_cache=lambda info: folder.open_piece_cache(config, entry, info),
                    install=False, peer_id=tunnel.remote_peer, fail_on_bad_piece=False,
                    enc_key=folder.key.enc_key, disk_path=disk_path, logical_main=logical,
                    hash_fn=hash_fn, digest_size=digest_size,
                )
                if cached is not None:
                    with folder.receive_lock:
                        still_authorized(cached.entry)
                        def install_cached(target_root, check_install):
                            cached.install(
                                target_root, before_replace=check_install, preserve_metadata=True,
                                enc_key=folder.key.enc_key, disk_path=disk_path, logical_main=logical,
                                owner=resolve_acl(logical, folder.posix_fs_acl_mode),
                            )
                            return cached.info

                        if folder.apply({**cached.entry, b"have": cached.count}, install_cached, remote_live=remote_live):
                            folder.restore_indexed_parent_mtime(disk_path)
                            with folder.lock:
                                folder.last_sync = int(time.time())
                continue

        # Fetch only verified bytes outside the mutation lock. Recheck the
        # destination snapshot and authorization immediately before applying.
        prefetched = None
        snapshot = None
        xattr = logical[b"type"] == 5
        if logical[b"state"] == 1 and entry.get(b"have", 0) > 0 and logical.get(b"size", 0) > 0:
            if xattr:
                snapshot = folder.xattr_download_snapshot(entry)
                if snapshot is not None:
                    still_authorized(entry)
                    prefetched = download_v2_bytes(
                        tunnel, verifier, hash_fn(encode(main)), entry,
                        request_size=request_size(limit, 32768),
                        encrypted=folder.key.encrypted, enc_key=folder.key.enc_key,
                        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw,
                    )
            elif logical[b"type"] == 1:
                snapshot = folder.can_download(entry, snapshot=True, remote_live=remote_live)
                if snapshot is not None:
                    still_authorized(entry)
                    prefetched = download_file(
                        tunnel, verifier, hash_fn(encode(main)), entry, return_info=True,
                        encrypted=folder.key.encrypted, enc_key=folder.key.enc_key,
                        hash_fn=hash_fn, digest_size=digest_size, sign_raw=sign_raw,
                    )

        def install_prefetched(root, check_install):
            if prefetched is None:
                return None
            if xattr:
                return prefetched if folder.xattr_download_snapshot(entry) == snapshot else None
            _, previous_root, stamp = snapshot
            if root != previous_root or disk_stamp(destination(root, disk_path)) != stamp:
                return None
            data, info = prefetched
            install_chunks(root, disk_path, (data,), before_replace=check_install,
                           perm=manifest_mode(logical, 0o644), mtime=logical.get(b"mtime"),
                           owner=resolve_acl(logical, folder.posix_fs_acl_mode))
            return info

        with folder.receive_lock:
            still_authorized(entry)
            config = folder.config
            if snapshot is not None and config != snapshot[0]:
                continue
            if folder.apply(entry, install_prefetched, remote_live=remote_live):
                if not xattr:
                    folder.restore_indexed_parent_mtime(disk_path)
                if logical[b"state"] == 1 and logical[b"type"] == 2 and config.path:
                    mtime = directory_mtime(logical)
                    if mtime is not None:
                        dir_mtimes.append((disk_path, destination(Path(config.path), disk_path), mtime))
                with folder.lock:
                    folder.last_sync = int(time.time())

    for _, target, mtime in sorted(dir_mtimes, key=lambda item: len(item[0]), reverse=True):
        if target.is_dir() and not target.is_symlink():
            apply_metadata(target, mtime=mtime, is_dir=True)
    if entries:
        with folder.lock:
            folder.last_sync = int(time.time())


def remote_tree(tunnel, channel, verifier, root, *, hash_fn=sha, digest_size=20, sign_raw=False,
                key=None, plain_manifest=False):
    names = sorted(node_children(tunnel, channel, (), root, hash_fn=hash_fn, digest_size=digest_size))
    entries = {}
    budget = ManifestBudget()
    for start in range(0, len(names), 256):
        for entry in manifest_entries(tunnel, channel, names[start:start + 256], budget=budget):
            path = entry_path(entry, digest_size=digest_size)
            if path in entries:
                raise ValueError("Duplicate path in the peer manifest")
            entries[path] = entry
    tree = Tree(entries, hash_fn=hash_fn, digest_size=digest_size)
    if plain_manifest:
        if tree.root != root:
            raise ValueError("Peer manifest differs from the advertised folder root")
        for entry in tree.entries.values():
            _verify_session_entry(key, verifier, entry, True)
    elif hasattr(verifier, "verify_manifest_allow_unauthorized"):
        if tree.root != root:
            raise ValueError("Peer manifest differs from the advertised folder root")
        unauthorized = set()
        for path, entry in tree.entries.items():
            if not verifier.verify_manifest_allow_unauthorized(entry[b"sig"], entry[b"main"]):
                unauthorized.add(path)
        if unauthorized:
            # Keep the full snapshot only to authenticate `root`; exclude
            # unauthorized entries from active demoted/read-only members.
            return Tree(
                {path: entry for path, entry in tree.entries.items() if path not in unauthorized},
                hash_fn=hash_fn, digest_size=digest_size,
            )
    else:
        tree.verify(verifier, root, sign_raw=sign_raw)
    return tree


def incremental_remote_tree(tunnel, channel, verifier, root, local, *, hash_fn=sha,
                            digest_size=20, sign_raw=False, key=None, plain_manifest=False):
    """Reconstruct the remote snapshot, not the union with our local tree."""
    if len(local.entries) > MAX_MANIFEST_ENTRIES:
        raise ValueError("Local manifest exceeds incremental snapshot budget")
    tunnel.message(channel, {b"m": b"get_have_pieces", b"prev_hash": bytes(digest_size)})
    availability_response = tunnel.expect(channel, b"have_pieces")
    available = availability_bits(root, availability_response, hash_fn=hash_fn, digest_size=digest_size)
    empty = bytes(digest_size)
    entries = {}
    prefixes = set()
    fetched = set()
    budget = DiffBudget()
    budget.size = len(encode(availability_response))
    pending = [((), root)]
    while pending:
        path, expected = pending.pop()
        summary, children = diff_node(tunnel, channel, path, expected, budget,
                                      hash_fn=hash_fn, digest_size=digest_size)
        if path:
            if summary != local.leaves.get(path, empty):
                # get_files is a recursive prefix query, including a changed
                # directory's own record. Fetch this subtree once.
                prefixes.add(path)
                continue
            if path in local.entries:
                entries[path] = local.entries[path]
        previous = local.children.get(path, {})
        for name, digest in children.items():
            child = path + (name,)
            if previous.get(name) == digest:
                entries.update(local.entries_under(child))
            elif local.children.get(child):
                pending.append((child, digest))
            else:
                prefixes.add(child)
        if len(entries) + len(prefixes) > MAX_MANIFEST_ENTRIES:
            raise ValueError("Incremental manifest exceeds snapshot budget")
    manifest_budget = ManifestBudget()
    manifest_budget.size = budget.size
    for entry in manifest_entries(tunnel, channel, sorted(b"/".join(path) for path in prefixes),
                                  budget=manifest_budget):
        path = entry_path(entry, digest_size=digest_size)
        if path in entries or not any(path[:depth] in prefixes for depth in range(1, len(path) + 1)):
            raise ValueError("Unexpected entry in incremental manifest")
        if plain_manifest:
            _verify_session_entry(key, verifier, entry, True)
        else:
            raw = encode(entry[b"main"])
            verifier.verify(entry[b"sig"], raw if sign_raw else hash_fn(raw))
        entries[path] = entry
        fetched.add(path)
        if len(entries) > MAX_MANIFEST_ENTRIES:
            raise ValueError("Incremental manifest exceeds snapshot budget")

    # Only the new records came from the peer. Reused records are identical
    # signed local records (for a standard share with the same authorized key).
    # Authenticate the combined remote view before applying anything.
    tree = Tree(entries, hash_fn=hash_fn, digest_size=digest_size)
    if tree.root != root:
        raise ValueError("Incremental manifest differs from the advertised folder root")
    for path, have in availability_counts(entries, available):
        entry = entries[path]
        if path in fetched:
            if entry.get(b"have", 0) != have:
                raise ValueError("Manifest and availability page disagree")
        elif entry.get(b"have", 0) != have:
            # Availability is remote, not local. Recheck the reused signature
            # before advertising newly available pieces of this record.
            if plain_manifest:
                _verify_session_entry(key, verifier, entry, True)
            else:
                raw = encode(entry[b"main"])
                verifier.verify(entry[b"sig"], raw if sign_raw else hash_fn(raw))
            entries[path] = {**entry, b"have": have}
    return tree


def same_root_counts(tree, bits):
    if len(tree.entries) > MAX_MANIFEST_ENTRIES or len(bits) > MAX_RECORD:
        raise ValueError("Availability summary exceeds snapshot budget")
    return tuple(have for _, have in availability_counts(tree.entries, bits))


def reconcile_same_root(session, channel, verifier, root, remote_hash, counts, public):
    """Reuse verified local signed metadata; transmit only availability and real offers."""
    folder, tunnel = session.folder, session.tunnel
    tree = session.wire_tree
    # Retire the availability stream before transfers or offers.
    tunnel.mux(4, channel)
    tunnel.flush_compressed()
    session.channels.pop(channel, None)
    if len(counts) != len(tree.entries):
        raise ValueError("Availability count length changed")
    if not folder.selective_idle(tree):
        # Real demand still goes through the existing installation and
        # conflict checks, keeping its complete remote-live context.
        entries = [{**tree.entries[path], b"have": have}
                   for path, have in zip(sorted(tree.entries), counts)]
        apply_entries(folder, tunnel, verifier, entries)
    session.apply_offers()
    session.refresh_tree()
    local = session.wire_tree
    if local.root != root or sorted(local.entries) != sorted(tree.entries):
        return False
    session.served.clear()
    offers = []
    pending = set()
    for path, remote in zip(sorted(local.entries), counts):
        entry = local.entries[path]
        have = entry.get(b"have", 0)
        count = entry[b"main"].get(b"npieces", 0)
        if have > remote or 0 < have < count and remote < count:
            offers.append(entry)
            pending.add(path)
    offers.sort(key=apply_order)
    deadline = time.monotonic() + OPERATION_TIMEOUT
    attempted = True
    channel = None
    for start in range(0, len(offers), 128):
        if channel is not None:
            tunnel.mux(4, channel)
            session.channels.pop(channel, None)
            channel = None
        if time.monotonic() >= deadline:
            attempted = False
            break
        channel, _, advertised_root = open_state(
            tunnel, public, folder.key.password, root,
            share_public=folder.public, verify_public=folder.key.verify_public,
            name=session.name, max_time_diff=session.max_time_diff,
            on_identity=session.remember_identity,
        )
        session.channels[channel] = Channel(kind="state")
        if advertised_root != root:
            attempted = False
            break
        page = offers[start:start + 128]
        tunnel.message(channel, {b"m": b"files", b"files": page})
        if not serve_offered(session, pending.intersection(
            entry_path(entry, digest_size=folder.key.digest_size) for entry in page
        ), hard_deadline=deadline):
            attempted = False
            break
    if channel is not None:
        tunnel.mux(4, channel)
        tunnel.flush_compressed()
        session.channels.pop(channel, None)
    if folder.config.selective:
        session.refresh_tree()
        current = session.wire_tree
        settled = (current.availability()[0] if attempted and current.root == root
                   and folder.selective_idle(current) else None)
        folder.remember_availability(tunnel.remote_peer, root, remote_hash, settled,
                                     settled is not None and bool(offers))
    log.debug("Peer reconcile: root_match=true avail_match=false mode=availability fetched=0 offers=%d attempted=%s",
              len(offers), attempted)
    return False


def reconcile(session):
    session.reconciling = True
    session.reconcile_deferred = False
    try:
        return reconcile_inner(session)
    finally:
        session.reconciling = False


def reconcile_inner(session):
    started = time.monotonic()
    tunnel, folder = session.tunnel, session.folder
    digest_size = folder.key.digest_size
    session.refresh_tree()
    local_entries = len(session.tree.entries)
    session.served.clear()
    public = folder.public or Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    def start_state():
        channel, verifier, root = open_state(
            tunnel, public, folder.key.password, session.tree.root,
            share_public=folder.public, verify_public=folder.key.verify_public if session.advanced is None else None,
            name=session.name, max_time_diff=session.max_time_diff, advanced_key=session.advanced,
            on_identity=session.remember_identity,
        )
        if session.advanced is None:
            folder.remember_public(verifier.public_bytes_raw())
        session.channels[channel] = Channel(kind="state")
        return channel, verifier, root

    channel, verifier, root = start_state()
    root_match = root == session.tree.root
    checkpoint_enabled = (folder.config.selective and isinstance(folder.key, StandardKey)
                          and folder.key.kind in ("B", "E", "H"))
    observed = None
    peer = tunnel.remote_peer
    avail_match = "na"
    selective_idle = "na"
    full_reason = "root_mismatch" if not root_match else "same_root_counts_unavailable"
    if root_match:
        availability, local_bits = session.tree.availability()
        previous, settled, advertised = (folder.availability_checkpoint(peer, root) if checkpoint_enabled
                                         else (availability, None, False))
        plain_standard = isinstance(folder.key, StandardKey) and folder.key.kind in ("A", "B")
        compact_enabled = plain_standard
        cached = folder.peer_bitlist(peer, root) if plain_standard else None
        if cached:
            known = cached[0]
        elif checkpoint_enabled and previous:
            # Compare against this peer's previously observed digest.
            known = previous
        elif compact_enabled or checkpoint_enabled:
            known = bytes(digest_size)
        else:
            known = previous or bytes(digest_size)
        tunnel.message(channel, {b"m": b"get_have_pieces", b"prev_hash": known})
        response = tunnel.expect(channel, b"have_pieces")
        remote_hash = response[b"hash"]
        reverse = response.get(b"prev_hash")
        if plain_standard and isinstance(reverse, bytes) and len(reverse) == len(availability) and reverse != availability and local_bits:
            tunnel.message(channel, {b"m": b"have_pieces", b"hash": availability, b"bitlist": local_bits})
        counts = None
        if plain_standard and b"bitlist" in response:
            try:
                bits = availability_bits(root, response, hash_fn=folder.key.hash_fn, digest_size=digest_size)
            except (ValueError, TypeError, KeyError):
                full_reason = "bitlist_hash_mismatch"
            else:
                try:
                    counts = same_root_counts(session.tree, bits)
                except (ValueError, TypeError, KeyError):
                    full_reason = "bitlist_decode_error"
                else:
                    session.seen_remote_availability = (root, remote_hash)
                    folder.remember_peer_bitlist(peer, root, remote_hash, bits)
        elif compact_enabled:
            known_remote = ((cached and cached[0] == remote_hash)
                            or (previous and previous == remote_hash))
            full_reason = "bitlist_missing_no_cache" if known_remote or previous or cached else "no_checkpoint"
        avail_match = "true" if remote_hash == availability else "false"
        if checkpoint_enabled and isinstance(remote_hash, bytes) and len(remote_hash) == folder.key.digest_size:
            observed = remote_hash
        # A verified settlement can skip work while the local selection is
        # idle. Compact counts still drive offers even when this peer has
        # no local download demand.
        same_settled_state = observed is not None and observed == previous and settled == availability
        if remote_hash == availability:
            idle_ready = True
        elif same_settled_state:
            idle_ready = bool(folder.selective_idle(session.wire_tree))
            selective_idle = "true" if idle_ready else "false"
        else:
            idle_ready = False
        if idle_ready:
            tunnel.mux(4, channel)
            session.channels.pop(channel, None)
            advertised = remote_hash != availability and advertised
            if advertised:
                # Permit a pull on this same tunnel when the other daemon
                # cannot dial us and its selection has changed independently
                # of its reported availability digest.
                wait_for_availability_pull(session)
            if observed is not None:
                folder.remember_availability(peer, root, observed, availability, advertised)
            if compact_enabled:
                log.debug("Peer reconcile: root_match=true avail_match=%s mode=idle fetched=0", avail_match)
            return session.advanced is None and not folder.config.service
        if compact_enabled:
            if counts is None and b"bitlist" not in response and cached and cached[0] == remote_hash:
                counts = same_root_counts(session.tree, cached[1])
            if counts is not None:
                return reconcile_same_root(session, channel, verifier, root, remote_hash, counts, public)
            if checkpoint_enabled and folder.selective_idle(session.wire_tree):
                # Same root and no local demand: do not download the file
                # list merely because availability digests differ.
                selective_idle = "true"
                tunnel.mux(4, channel)
                session.channels.pop(channel, None)
                if observed is not None:
                    folder.remember_availability(peer, root, observed, availability, False)
                log.debug("Peer reconcile: root_match=true avail_match=%s mode=idle fetched=0", avail_match)
                return session.advanced is None and not folder.config.service
            # An unusable summary may require compatibility fallback, but
            # never request metadata on the finished availability stream.
            tunnel.mux(4, channel)
            tunnel.flush_compressed()
            session.channels.pop(channel, None)
            channel, verifier, root = start_state()
            root_match = root == session.tree.root
            # Preserve the observation only for the same signed root.
            # The full fallback independently verifies the manifest.
            if not root_match:
                observed = None
                full_reason = "root_mismatch"
    elif checkpoint_enabled:
        folder.availability_checkpoint(peer, root)  # Discard a hint for a different manifest.
    # Do not allocate concurrent full manifests for an empty-selection
    # reader. Busy sessions finish this state exchange and retry normally.
    metadata_root = root if not root_match and folder.metadata_only_reader() else None
    if metadata_root is not None and not folder.try_metadata_import(metadata_root):
        session.reconcile_deferred = True
        tunnel.mux(4, channel)
        session.channels.pop(channel, None)
        tunnel.flush_compressed()
        log.debug("Peer reconcile: root_match=false mode=metadata-deferred fetched=0")
        return False
    try:
        if metadata_root is not None and folder.tree(
                allow_upload=tunnel.wire.content_limit(uploading=True) != 0).root != session.wire_tree.root:
            session.reconcile_deferred = True
            tunnel.mux(4, channel)
            session.channels.pop(channel, None)
            tunnel.flush_compressed()
            return False
        remote = None
        fetch_mode = "full"
        inc_err = None
        if session.advanced is None and session.tree.entries and not root_match and any(root):
            try:
                remote = incremental_remote_tree(
                    tunnel, channel, verifier, root, session.tree,
                    hash_fn=folder.key.hash_fn, digest_size=folder.key.digest_size, sign_raw=folder.key.sign_raw,
                    key=folder.key, plain_manifest=session.plain_manifest,
                )
                fetch_mode = "inc"
            except (ValueError, KeyError, TypeError, EOFError, InvalidSignature) as error:
                # Older peers may reject nested node queries or omit the bitlist.
                # Start a new state snapshot, never mix responses across epochs.
                fetch_mode = "fallback"
                inc_err = str(error) or type(error).__name__
                tunnel.mux(4, channel)
                session.channels.pop(channel, None)
                channel, verifier, root = start_state()
                if metadata_root is not None and root != metadata_root:
                    session.reconcile_deferred = True
                    tunnel.mux(4, channel)
                    session.channels.pop(channel, None)
                    tunnel.flush_compressed()
                    return False
                observed = None
        if remote is None:
            remote = remote_tree(
                tunnel, channel, verifier, root,
                hash_fn=folder.key.hash_fn, digest_size=folder.key.digest_size, sign_raw=folder.key.sign_raw,
                key=folder.key, plain_manifest=session.plain_manifest,
            )
        fetched = len(remote.entries)
        remote_wire = _session_tree_to_wire_tree(folder.key, remote, session.plain_manifest)
        apply_entries(folder, tunnel, verifier, remote_wire.entries.values())
    finally:
        if metadata_root is not None:
            folder.finish_metadata_import(metadata_root)
    session.refresh_tree()
    if folder.key.signer is None and not session.wire_tree.entries:
        tunnel.mux(4, channel)
        session.channels.pop(channel, None)
        return False

    # Keep the immutable snapshot whose availability is actually offered.
    # Incoming offers can refresh session.tree while files are being served.
    local_wire = session.wire_tree
    local_session = session.tree
    offers = []
    pending = set()
    for path, entry in local_wire.entries.items():
        previous = remote_wire.entries.get(path)
        main = entry[b"main"]
        available = entry.get(b"have", 0)
        count = main.get(b"npieces", 0)
        if main[b"state"] == 1 and main[b"type"] in (1, 5) and not available and count:
            continue
        incomplete = 0 < available < count
        previous_have = previous.get(b"have", 0) if previous is not None else 0
        if previous is None or newer(entry, previous, hash_fn=folder.key.hash_fn) or (
            entry[b"sig"] == previous[b"sig"] and (available > previous_have or incomplete and previous_have < count)
        ):
            offers.append(entry)
            if main[b"state"] == 1 and available:
                pending.add(path)
    offers.sort(key=apply_order)
    availability_only = (
        observed is not None and root == local_session.root
        and all(remote_wire.entries.get(entry_path(entry, digest_size=digest_size), {}).get(b"sig") == entry[b"sig"] for entry in offers)
    )

    # Metadata-changing offers retain their ordinary flow. For an identical
    # signed root use one availability page per state channel; some peers
    # consume only its first files message. Merely declining the available
    # pieces is not a failed metadata commit.
    deadline = time.monotonic() + OPERATION_TIMEOUT
    attempted = True
    if availability_only:
        for start in range(0, len(offers), 128):
            if start:
                tunnel.mux(4, channel)
                session.channels.pop(channel, None)
                if time.monotonic() >= deadline:
                    attempted = False
                    channel = None
                    break
                channel, _, advertised = open_state(
                    tunnel, public, folder.key.password, local_session.root,
                    share_public=folder.public, verify_public=folder.key.verify_public,
                    name=session.name, max_time_diff=session.max_time_diff,
                    on_identity=session.remember_identity,
                )
                session.channels[channel] = Channel(kind="state")
                if advertised != local_session.root:
                    attempted = False
                    break
            page = offers[start:start + 128]
            outbound = [_wire_to_session_entry(folder.key, entry, session.plain_manifest) for entry in page]
            tunnel.message(channel, {b"m": b"files", b"files": outbound})
            if not serve_offered(session, pending.intersection(
                entry_path(entry, digest_size=digest_size) for entry in page
            ), hard_deadline=deadline):
                attempted = False
                break
    else:
        for start in range(0, len(offers), 128):
            outbound = [
                _wire_to_session_entry(folder.key, entry, session.plain_manifest)
                for entry in offers[start:start + 128]
            ]
            tunnel.message(channel, {b"m": b"files", b"files": outbound})
        serve_offered(session, pending)
    if channel is not None:
        tunnel.mux(4, channel)
        tunnel.flush_compressed()
        session.channels.pop(channel, None)
    if observed is not None and root == local_session.root:
        settled = (local_session.availability()[0]
                   if attempted and availability_only and folder.selective_idle(local_wire) else None)
        folder.remember_availability(peer, root, observed, settled, settled is not None and bool(offers))
    detail = f' inc_err="{inc_err}"' if inc_err is not None else ""
    log.debug(
        "Peer reconcile: dir=%s root_match=%s avail_match=%s selective_idle=%s local=%d mode=%s fetched=%d offers=%d avail_only=%s attempted=%s reason=%s ms=%d%s",
        "in" if session.incoming else "out",
        str(root_match).lower(),
        avail_match,
        selective_idle,
        local_entries,
        fetch_mode,
        fetched,
        len(offers),
        str(availability_only).lower(),
        str(attempted).lower(),
        full_reason,
        int((time.monotonic() - started) * 1000),
        detail,
    )
    return False


def wait_for_availability_pull(session):
    tunnel = session.tunnel
    hard = time.monotonic() + OPERATION_TIMEOUT
    deadline = time.monotonic() + 2.0
    while (remaining := min(hard, deadline) - time.monotonic()) > 0:
        tunnel.flush_compressed()
        if not tunnel.has_buffered_rx() and not socket_io(wait_readable, tunnel.wire.sock, remaining):
            return
        try:
            session.receive(deadline=hard, yield_heartbeat=True)
        except EOFError:
            if session.channels or session.folder.config != session.config:
                raise
            return
        if session.channels:
            deadline = time.monotonic() + 2.0


def serve_offered(session, pending, *, hard_deadline=None):
    tunnel = session.tunnel
    idle_deadline = time.monotonic() + 2.0
    if hard_deadline is None:
        hard_deadline = time.monotonic() + OPERATION_TIMEOUT
    while pending - session.served and time.monotonic() < hard_deadline:
        if any(item.upload is not None or item.sent_v3 for item in session.channels.values()):
            session.receive(deadline=hard_deadline)
            idle_deadline = time.monotonic() + 2.0
            continue
        wait = min(idle_deadline, hard_deadline) - time.monotonic()
        tunnel.flush_compressed()
        if not tunnel.has_buffered_rx() and (wait <= 0 or not socket_io(wait_readable, tunnel.wire.sock, wait)):
            break
        before_served = len(session.served)
        session.receive(deadline=hard_deadline)
        if (
            len(session.served) != before_served
            or any(item.upload is not None or item.sent_v3 for item in session.channels.values())
        ):
            idle_deadline = time.monotonic() + 2.0
    return time.monotonic() < hard_deadline and not any(
        item.path in pending and (item.upload is not None or item.sent_v3)
        for item in session.channels.values()
    )


def sync_peer_connection(
    folder, connection, endpoint, port, name, *,
    track=None, max_time_diff=0, ifp=100,
    compress_stream=False,
    compress_delay_size=DEFAULT_COMPRESS_DELAY_SIZE,
    compress_delay_time=DEFAULT_COMPRESS_DELAY_TIME,
    on_tunnel_stats=None, lan_peer_id=None, on_authenticated=None,
):
    advanced = folder.key if isinstance(folder.key, AdvancedKey) else None
    standard_lan = (lan_peer_id is not None and isinstance(folder.key, StandardKey)
                    and folder.key.kind in ("A", "B") and not folder.config.service)
    use_psk = standard_lan and lan_peer_id[0] >> 4 >= 2
    if use_psk:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # PSK authentication; no certificate ciphers.
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers("DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-GCM-SHA384")
            context.options |= ssl.OP_NO_TICKET | ssl.OP_NO_RENEGOTIATION
            identity = base64.b32encode(folder.key.share).decode("ascii")
            context.set_psk_client_callback(lambda _: (identity, folder.key.password))
            connection = context.wrap_socket(connection, do_handshake_on_connect=False)
        except (OSError, ValueError):
            connection.close()
            raise
    if advanced is not None:
        if advanced.revoked:
            connection.close()
            raise EOFError("Local advanced membership is revoked")
        try:
            connection = advanced.wrap_tls(connection, server_side=False)
        except (OSError, ValueError):
            connection.close()
            raise
    with connection, (track(connection) if track else nullcontext(SocketWire(connection))) as wire:
        try:
            if use_psk:
                connection.settimeout(15)
                socket_io(connection.do_handshake)
            tunnel = Tunnel(
                wire, endpoint, port, folder.key, folder.peer_id,
                verbose=False, ifp=ifp,
                compress_stream=compress_stream,
                compress_delay_size=compress_delay_size,
                compress_delay_time=compress_delay_time,
                secure_share=folder.key.share if use_psk or advanced is not None else None,
            )
        except (AdvancedAccessRevoked, ssl.SSLError) as error:
            # An alert before authenticating the owner does not establish revocation.
            if (advanced is not None and connection.advanced_user == advanced.owner
                    and (isinstance(error, AdvancedAccessRevoked)
                         or error.reason == "SSLV3_ALERT_CERTIFICATE_REVOKED")):
                advanced.mark_revoked()
            raise
        if standard_lan and tunnel.remote_peer != lan_peer_id:
            raise ValueError("Peer ID differs from the LAN announcement")
        wire.authenticated = True
        # Record the outgoing contact before reconciliation so the roster
        # matches incoming sessions and the file that transfer writes.
        if on_authenticated is not None:
            on_authenticated(tunnel.remote_peer.hex())
        try:
            with PeerSession(tunnel, folder, name, incoming=False, max_time_diff=max_time_diff) as session:
                try:
                    idle = reconcile(session)
                except OSError as error:
                    error.reconcile_peer_id = tunnel.remote_peer
                    raise
                if not session.reconcile_deferred:
                    folder.peer_reconciled(tunnel.remote_peer)
                return tunnel.remote_peer.hex(), idle
        finally:
            if on_tunnel_stats is not None:
                on_tunnel_stats(tunnel, incoming=False)


def _canonical_ip(raw_ip):
    addr = ip_address(raw_ip.split("%", 1)[0])
    return getattr(addr, "ipv4_mapped", None) or addr


def sync_peer(
    folder, address, port, name, *,
    track=None, max_time_diff=0,
    compress_stream=False,
    compress_delay_size=DEFAULT_COMPRESS_DELAY_SIZE,
    compress_delay_time=DEFAULT_COMPRESS_DELAY_TIME,
    on_tunnel_stats=None, lan_peer_id=None, on_authenticated=None,
):
    connection = socket_io(socket.create_connection, (address, port), 5)
    endpoint = _canonical_ip(connection.getpeername()[0])
    return sync_peer_connection(
        folder, connection, endpoint, port, name,
        track=track, max_time_diff=max_time_diff, ifp=100,
        compress_stream=compress_stream,
        compress_delay_size=compress_delay_size,
        compress_delay_time=compress_delay_time,
        on_tunnel_stats=on_tunnel_stats, lan_peer_id=lan_peer_id,
        on_authenticated=on_authenticated,
    )


def accept_peer(
    wire, get_folder, peer_id, name, *,
    max_time_diff=0, peer_address=None, ifp=100, transport=None,
    compress_stream=False,
    compress_delay_size=DEFAULT_COMPRESS_DELAY_SIZE,
    compress_delay_time=DEFAULT_COMPRESS_DELAY_TIME,
    on_authenticated=None, on_closed=None, on_tunnel_stats=None, secure_share=None, invitations=None,
    reject_revoked=False,
):
    def key_for_share(share):
        folder = get_folder(share)
        if folder is not None:
            return None if isinstance(folder.key, AdvancedKey) else folder.key
        return invitations.credential(share) if invitations is not None else None

    tunnel = Tunnel.accept(
        wire, key_for_share, peer_id, ifp=ifp,
        compress_stream=compress_stream,
        compress_delay_size=compress_delay_size,
        compress_delay_time=compress_delay_time,
        secure_share=secure_share,
        reject_revoked=reject_revoked,
    )
    if invitations is not None and secure_share is None and invitations.serve_invite(tunnel):
        return
    wire.authenticated = True
    connection = wire.sock
    folder = get_folder(tunnel.share)
    if folder is None:
        raise EOFError("Folder is unavailable")
    pid = tunnel.remote_peer.hex()
    if transport is None:
        transport = "relay" if ifp >= 10000 else "tcp"
    if on_authenticated is not None and on_authenticated(folder, pid, transport, connection) is False:
        raise EOFError("Incoming session superseded by direct connection")
    age = int(time.time())
    if peer_address is None:
        try:
            remote = connection.getpeername()
            if isinstance(remote, tuple) and remote:
                peer_address = str(_canonical_ip(remote[0]))
            else:
                peer_address = "relay"
        except (OSError, ValueError):
            peer_address = "relay"
    peer = {"id": pid, "address": peer_address, "online": True, "lastseen": age, "transport": transport}
    with folder.lock:
        folder.set_peer_endpoint(f"incoming:{pid}", peer)
    try:
        with PeerSession(tunnel, folder, name, incoming=True, max_time_diff=max_time_diff) as session:
            next_poll = time.monotonic() + 1
            streak = 0
            last_poll = time.monotonic()
            observed = folder.sync_revision
            while True:
                if folder.config != session.config or (tunnel.wire.cancelled is not None
                                                       and tunnel.wire.cancelled.is_set()):
                    raise EOFError("Folder settings changed or session interrupted")
                revision = folder.sync_revision
                if revision != observed:
                    observed = revision
                    streak = 0
                    next_poll = max(time.monotonic(), last_poll + 0.5)
                delay = max(0, next_poll - time.monotonic())
                session.tunnel.flush_compressed()
                if delay == 0:
                    last_poll = time.monotonic()
                    idle = reconcile(session)
                    if not session.reconcile_deferred:
                        folder.peer_reconciled(tunnel.remote_peer)
                        with folder.lock:
                            folder.last_sync = int(time.time())
                    with folder.lock:
                        after = folder.sync_revision
                    streak = min(2, streak + 1) if idle and after == revision else 0
                    observed = after
                    next_poll = time.monotonic() + idle_poll_seconds(streak)
                elif session.tunnel.has_buffered_rx() or socket_io(wait_readable, connection, min(delay, 0.5)):
                    # A complete heartbeat is an idle event, not a reason
                    # to wait for another frame past the reconciliation poll.
                    session.receive(yield_heartbeat=True)
                session.apply_offers()
    finally:
        if on_tunnel_stats is not None:
            on_tunnel_stats(tunnel, incoming=True)
        if on_closed is not None:
            on_closed(folder, pid, transport, connection)
        with folder.lock:
            peer["online"] = False
            peer["lastseen"] = int(time.time())
