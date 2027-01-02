# SPDX-License-Identifier: MPL-2.0

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext, redirect_stdout
from dataclasses import replace
import hashlib
import json
from io import StringIO
from ipaddress import IPv4Address
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rustle_sync import Client, RemoteEntry, RemoteFile
from rustle_sync import codec
from rustle_sync.__main__ import main as cli_main
from rustle_sync.filedata import FileSource
from rustle_sync import lan
from rustle_sync.index import Folder
from rustle_sync.manifest import availability_counts
from rustle_sync.peer import PeerSession, incremental_remote_tree, reconcile
from rustle_sync.pieces import PieceCache, SourceMetadataMismatch, staged_path, validate_metadata
from rustle_sync.protocol import SocketWire, StandardKey, SubstreamClosed, open_state
from rustle_sync.protocol import StreamCipher, Tunnel, Wire, load_or_create_peer_id
from rustle_sync.publish import PIECE_SIZE, V3, metadata, serve_file, serve_files
from rustle_sync.resume import MAGIC, METADATA_BLOCK_SIZE, PieceStream, download_v2, resume
from rustle_sync.store import FolderConfig, Store
from rustle_sync.streams import StreamRules, _getxattr, _setxattr
from rustle_sync.tree import Tree


ADDRESS = IPv4Address("192.0.2.10")
PORT = 36481
NAME = b"demo.bin"
PEER = bytes(range(20))
REMOTE_PEER = bytes(range(20, 40))
WRITE_KEY = b"A" + base64.b32encode(PEER)
SIGNING = Ed25519PrivateKey.from_private_bytes(PEER + bytes(12))
PUBLIC = SIGNING.public_key()
READ_KEY = b"B" + base64.b32encode(codec.sha(PUBLIC.public_bytes_raw()))


def signed_file(data, *, name=NAME, path=None, state=1, perm=0o644, mtime=1700000000, time_val=100, otime=4):
    parts = [name] if path is None else list(path)
    main = {
        b"path": parts, b"state": state, b"type": 1, b"size": len(data),
        b"perm": perm, b"mtime": mtime, b"owner": PEER, b"time": time_val, b"otime": otime,
    }
    entry = {b"main": main}
    if data:
        info = metadata(data)
        main[b"hash"] = codec.sha(info[b"pieces"])
        main[b"npieces"] = len(info[b"pieces"]) // 20
        if state == 1:
            entry[b"have"] = main[b"npieces"]
    digest = codec.sha(codec.encode(main))
    entry[b"sig"] = SIGNING.sign(digest)
    return entry, digest


def signed_dir(path, *, state=1, perm=0o755, mtime=1700000000, time_val=100, otime=1):
    main = {
        b"path": list(path), b"state": state, b"type": 2,
        b"perm": perm, b"mtime": mtime, b"owner": PEER, b"time": time_val, b"otime": otime,
    }
    digest = codec.sha(codec.encode(main))
    entry = {b"main": main, b"sig": SIGNING.sign(digest)}
    return entry, digest


def signed_symlink(path, target, *, state=1, time_val=100, otime=1):
    main = {
        b"path": list(path), b"state": state, b"type": 3, b"link": target,
        b"owner": PEER, b"time": time_val, b"otime": otime, b"write_times": 1,
    }
    digest = codec.sha(codec.encode(main))
    entry = {b"main": main, b"sig": SIGNING.sign(digest)}
    return entry, digest


def signed_xattr(path, value, *, state=1, time_val=100, otime=1):
    info = metadata(value)
    main = {
        b"path": list(path), b"state": state, b"type": 5, b"size": len(value),
        b"hash": codec.sha(info[b"pieces"]), b"npieces": len(info[b"pieces"]) // 20,
        b"owner": PEER, b"time": time_val, b"otime": otime,
    }
    digest = codec.sha(codec.encode(main))
    entry = {b"main": main, b"sig": SIGNING.sign(digest)}
    if state == 1:
        entry[b"have"] = main[b"npieces"]
    return entry, digest


def snapshot(data):
    entry, digest = signed_file(data)
    tunnel = Mock(peer=PEER, share=bytes(20))
    tunnel.open.return_value = b"data"
    tunnel.expect.side_effect = [
        {b"nodes": {b"/": {b"offset": 0, b"children": {NAME: digest}}}},
        {b"files": [entry]},
    ]
    tunnel.record.return_value = {b"data": data, b"meta": codec.encode({b"info": metadata(data)})}
    return tunnel, b"stat", PUBLIC, codec.sha(digest)


def make_tunnel_pair():
    """Create two connected encrypted `Tunnel` objects over a local socketpair."""
    s1, s2 = socket.socketpair()
    f1_in, f1_out = s1.makefile("rb"), s1.makefile("wb")
    f2_in, f2_out = s2.makefile("rb"), s2.makefile("wb")
    key_a = bytes(range(1, 21))
    key_b = bytes(range(21, 41))
    nonce_a = bytes(range(16))
    nonce_b = bytes(range(16, 32))

    def build(incoming, outgoing, tx, rx, peer, remote_peer):
        t = object.__new__(Tunnel)
        t.wire = Wire(incoming, outgoing)
        t.share = bytes(20)
        t.tx = tx
        t.rx = rx
        t.peer = peer
        t.remote_peer = remote_peer
        t.pending = {}
        t.verbose = False
        t.on_unmatched = None
        t.last_tx = 0.0
        # This socketpair fixture bypasses the real Tunnel constructors.
        t._rx_heartbeats = 0
        return t

    t1 = build(f1_in, f1_out, StreamCipher(key_a, nonce_a), StreamCipher(key_b, nonce_b), PEER, REMOTE_PEER)
    t2 = build(f2_in, f2_out, StreamCipher(key_b, nonce_b), StreamCipher(key_a, nonce_a), REMOTE_PEER, PEER)

    def close():
        for obj in (f1_in, f1_out, f2_in, f2_out, s1, s2):
            try:
                obj.close()
            except OSError:
                pass

    return t1, t2, close


class SelectiveReconcileTests(unittest.TestCase):
    def test_idle_contact_backoff_resets_for_local_selection_or_peer_notification(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            root = work / "share"
            root.mkdir()
            store = Store(work / "state")
            stack.callback(store.close)
            key = StandardKey(StandardKey.generate(version=2).read_key)
            config = FolderConfig("1", key.key.decode(), "share", str(root), selective=True)
            store.put_folder(config)
            folder = Folder(config, store, PEER, key=key)
            revision = folder.sync_revision
            for endpoint in ("127.0.0.1:1234", "utp:127.0.0.1:1234", "relay:peer"):
                folder.finish_contact(endpoint, True, revision, 0)
                self.assertFalse(folder.idle_contact_waiting(endpoint, 0))
                folder.finish_contact(endpoint, True, revision, 3)
                self.assertFalse(folder.idle_contact_waiting(endpoint, 3))
                folder.finish_contact(endpoint, True, revision, 6)
                self.assertTrue(folder.idle_contact_waiting(endpoint, 11))
                self.assertFalse(folder.idle_contact_waiting(endpoint, 12))
                folder.finish_contact(endpoint, True, revision, 12)
                self.assertTrue(folder.idle_contact_waiting(endpoint, 23))
                self.assertFalse(folder.idle_contact_waiting(endpoint, 24))
            folder.configure(replace(config, selected=("wanted",)))
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 13))
            revision = folder.sync_revision
            folder.finish_contact("relay:peer", True, revision, 13)
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 13))
            folder.notify_sync()
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 16))
            folder.finish_contact("relay:peer", True, revision, 16)
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 16))
            revision = folder.sync_revision
            folder.finish_contact("relay:peer", True, revision, 16)
            folder.finish_contact("relay:peer", True, revision, 19)
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 19))
            folder.finish_contact("relay:peer", True, revision, 22)
            self.assertTrue(folder.idle_contact_waiting("relay:peer", 22))
            folder.finish_contact("relay:peer", False, revision, 23)
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 23))
            folder.finish_contact("relay:peer", True, revision, 24)
            self.assertFalse(folder.idle_contact_waiting("relay:peer", 24))

    def test_incremental_manifest_reconstructs_remote_only_paths_and_piece_counts(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            root = work / "owner"
            root.mkdir()
            key = StandardKey(WRITE_KEY)
            store = Store(work / "state")
            stack.callback(store.close)
            config = FolderConfig("1", key.key.decode(), "owner", str(root))
            store.put_folder(config)
            owner = Folder(config, store, PEER, key=key)
            (root / "wide").mkdir()
            (root / "nested").mkdir()
            for n in range(1024):
                (root / "wide" / f"old-{n:04d}").touch()
            (root / "nested" / "modified").write_bytes(b"old content")
            (root / "nested" / "deleted").write_bytes(b"delete this")
            (root / "unselected").write_bytes(b"another file")
            owner.scan()
            original = owner.tree()
            # A local-only, valid signed version must not be mistaken for
            # a remote entry. Retain the remote have count, not our own.
            only, _ = signed_file(b"", name=b"local-only")
            entries = dict(original.entries)
            entries[(b"local-only",)] = only
            selected = (b"unselected",)
            entries[selected] = {**entries[selected], b"have": 0}
            local = Tree(entries)

            # First change a nested leaf without changing directory metadata.
            (root / "nested" / "modified").write_bytes(b"new content, different size")
            owner.scan()
            changed = owner.tree()

            def fetch(local, expected, tamper=False):
                requests = []

                class ObservedSession(PeerSession):
                    def state(self, channel_id, channel, message, record_size):
                        kind = message.get(b"m")
                        if kind == b"get_files":
                            requests.extend(message[b"paths"])
                        if kind == b"get_nodes" and tamper:
                            name = message[b"paths"][0]
                            self.tunnel.message(channel_id, {b"m": b"nodes", b"nodes": {
                                name: {b"offset": 0, b"children": {b"forged": bytes(20)},
                                       b"file": bytes(20), b"more": 0},
                            }})
                            return
                        return super().state(channel_id, channel, message, record_size)

                client, server = socket.socketpair()

                def respond():
                    with server:
                        tunnel = Tunnel.accept(SocketWire(server, timeout=3), lambda _: key, PEER)
                        with ObservedSession(tunnel, owner, b"owner", incoming=True) as session:
                            try:
                                while True:
                                    session.receive()
                            except EOFError:
                                pass

                with ThreadPoolExecutor(max_workers=1) as executor:
                    done = executor.submit(respond)
                    with client:
                        tunnel = Tunnel(SocketWire(client, timeout=3), IPv4Address("127.0.0.1"),
                                        38380, StandardKey(key.read_key), peer_id=REMOTE_PEER, verbose=False)
                        with PeerSession(tunnel, owner, b"client", incoming=False):
                            channel, verifier, advertised = open_state(tunnel, PUBLIC.public_bytes_raw(),
                                                                        key.password, local.root)
                            self.assertEqual(advertised, expected.root)
                            if tamper:
                                with self.assertRaisesRegex(ValueError, "directory hashes"):
                                    incremental_remote_tree(tunnel, channel, verifier, advertised, local)
                            else:
                                rebuilt = incremental_remote_tree(tunnel, channel, verifier, advertised, local)
                                self.assertEqual(rebuilt.root, expected.root)
                                self.assertEqual(rebuilt.entries, expected.entries)
                    done.result(timeout=5)
                return requests

            self.assertEqual(fetch(local, changed), [b"/nested/modified//"])
            self.assertEqual(fetch(local, changed, tamper=True), [])
            (root / "nested" / "deleted").unlink()
            (root / "nested" / "added").write_bytes(b"added")
            owner.scan()
            updated = owner.tree()
            paths = fetch(changed, updated)
            self.assertTrue(paths)
            self.assertTrue(all(path.startswith(b"/nested/") for path in paths))
            self.assertNotIn(b"/wide//", paths)
            self.assertEqual(updated.entries[(b"nested", b"deleted")][b"main"][b"state"], 2)

    def test_availability_v4_counts_shared_vectors(self):
        vectors = json.loads((Path(__file__).resolve().parents[2] / "resources" /
                              "test-vectors" / "availability-v4.json").read_text())
        for vector in vectors:
            with self.subTest(vector=vector["name"]):
                entries = {(b"file",): {b"main": {
                    field.encode(): vector[field] for field in ("state", "type", "npieces")
                }}}
                bits = bytes.fromhex(vector["bitlist"])
                if vector["have"] is None:
                    with self.assertRaises(ValueError):
                        list(availability_counts(entries, bits))
                else:
                    self.assertEqual(list(availability_counts(entries, bits)),
                                     [((b"file",), vector["have"])])

    def test_selective_idle_checks_selected_ranges_and_reuses_snapshot_availability(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            key = StandardKey(StandardKey.generate(version=2).read_key)
            root = work / "share"
            root.mkdir()
            store = Store(work / "state")
            stack.callback(store.close)
            config = FolderConfig("1", key.key.decode(), "share", str(root), selective=True)
            store.put_folder(config)
            folder = Folder(config, store, PEER, key=key)
            # Tombstone-heavy tree, like a long-lived read-only share.
            entries = {(f"old-{n:05}".encode(),): {b"main": {b"state": 2}}
                       for n in range(20_000)}
            path = (b"selected", b"missing")
            entries[path] = {b"main": {b"state": 1, b"type": 1, b"npieces": 1}}
            tree = Tree(entries)
            availability = tree.availability()
            self.assertEqual(availability, (codec.sha(tree.root + b"\x02" * 20_001), b"\x02" * 20_001))
            self.assertIs(availability, tree.availability())
            self.assertEqual(list(tree.entries_under((b"selected",))), [(path, entries[path])])
            self.assertTrue(folder.selective_idle(tree))
            folder.configure(replace(config, selected=("selected",)))
            self.assertFalse(folder.selective_idle(tree))
            folder.configure(replace(config, selected=("selected",), excluded=("selected",)))
            self.assertTrue(folder.selective_idle(tree))
            folder.configure(replace(config, selected=("selected", "selected/missing"), excluded=("selected",)))
            self.assertFalse(folder.selective_idle(tree))

    def test_transient_peer_alert_requires_recent_other_reconciliation(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            key = StandardKey(StandardKey.generate(version=2).read_key)
            root = work / "share"
            root.mkdir()
            store = Store(work / "state")
            stack.callback(store.close)
            config = FolderConfig("1", key.key.decode(), "share", str(root))
            store.put_folder(config)
            folder = Folder(config, store, PEER, key=key)
            a, b = socket.socketpair()
            b.close()
            with a, self.assertRaises(BrokenPipeError) as raised:
                SocketWire(a).write(b"peer closed")
            error = raised.exception
            error.reconcile_peer_id = REMOTE_PEER
            self.assertFalse(folder.redundant_peer_error(error))
            with patch("rustle_sync.index.time.monotonic", return_value=0):
                folder.peer_reconciled(REMOTE_PEER)
                self.assertFalse(folder.redundant_peer_error(error))
                folder.peer_reconciled(b"Q" * 20)
            with patch("rustle_sync.index.time.monotonic", return_value=31):
                self.assertTrue(folder.redundant_peer_error(error))
            other = b"Q" * 20
            from rustle_sync.index import MAX_IDLE_SECONDS
            from rustle_sync.protocol import IO_TIMEOUT, OPERATION_TIMEOUT
            with patch("rustle_sync.index.time.monotonic", return_value=3 * MAX_IDLE_SECONDS + IO_TIMEOUT):
                self.assertFalse(folder.redundant_peer_error(error))
                folder.peer_session_started(other)
                self.assertTrue(folder.redundant_peer_error(error))
                folder.peer_session_finished(other)
                self.assertFalse(folder.redundant_peer_error(error))
                folder.peer_session_started(other)
            with patch("rustle_sync.index.time.monotonic", return_value=3 * MAX_IDLE_SECONDS + OPERATION_TIMEOUT):
                self.assertFalse(folder.redundant_peer_error(error))
                folder.peer_session_finished(other)
                folder.peer_reconciled(other)
                self.assertTrue(folder.redundant_peer_error(error))
                # The pre-authentication route can report a typed socket
                # failure, but the failed peer itself is not alternate health.
                del error.reconcile_peer_id
                self.assertTrue(folder.redundant_peer_error(error, REMOTE_PEER))
                self.assertFalse(folder.redundant_peer_error(error, other))
                local = BlockingIOError("local file unavailable")
                local.reconcile_peer_id = REMOTE_PEER
                self.assertFalse(folder.redundant_peer_error(local))
                self.assertFalse(folder.redundant_peer_error(ValueError("bad signature")))

    def test_selective_seed_declined_offer_settles_and_remains_pullable(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            owner_key = StandardKey.generate(version=2)
            read_key = StandardKey(owner_key.read_key)

            def make(name, key, peer_id, selective=False):
                root = work / name
                root.mkdir()
                store = Store(work / (name + "-state"))
                stack.callback(store.close)
                config = FolderConfig("1", key.key.decode(), name, str(root), selective=selective)
                store.put_folder(config)
                return root, Folder(config, store, peer_id, key=key)

            source, owner = make("owner", owner_key, b"O" * 20)
            seed_path, seed = make("seed", read_key, PEER, selective=True)
            dest, receiver = make("receiver", read_key, REMOTE_PEER, selective=True)
            data = b"read-only selective source still serves explicit pulls"
            (source / "live.txt").write_bytes(data)
            for i in range(12):
                (source / f"old-{i}").write_bytes(b"tombstone")
            owner.scan()
            for i in range(12):
                (source / f"old-{i}").unlink()
            owner.scan()

            def round_trip(local, remote):
                requests = []

                class ObservedSession(PeerSession):
                    def state(self, channel_id, channel, message, record_size):
                        kind = message.get(b"m")
                        if kind in (b"get_files", b"get_have_pieces", b"files"):
                            requests.append(kind)
                        return super().state(channel_id, channel, message, record_size)

                client, server = socket.socketpair()

                def respond():
                    with server:
                        tunnel = Tunnel.accept(SocketWire(server, timeout=5),
                                               lambda _: remote.key, remote.peer_id)
                        with ObservedSession(tunnel, remote, b"source", incoming=True) as session:
                            try:
                                while True:
                                    session.receive()
                                    session.apply_offers()
                            except EOFError:
                                pass

                local.scan()
                with ThreadPoolExecutor(max_workers=1) as executor:
                    done = executor.submit(respond)
                    with client:
                        tunnel = Tunnel(SocketWire(client, timeout=5), IPv4Address("127.0.0.1"),
                                        38380, local.key, peer_id=local.peer_id, verbose=False)
                        with PeerSession(tunnel, local, b"destination", incoming=False) as session:
                            reconcile(session)
                    done.result(timeout=10)
                return requests

            round_trip(seed, owner)
            round_trip(receiver, owner)
            seed.configure(replace(seed.config, selected=("live.txt",)))
            round_trip(seed, owner)
            self.assertEqual((seed_path / "live.txt").read_bytes(), data)
            self.assertFalse((dest / "live.txt").exists())
            root = seed.tree().root
            self.assertEqual(root, receiver.tree().root)
            self.assertNotEqual(seed.tree().availability()[0], receiver.tree().availability()[0])
            first = round_trip(seed, receiver)
            self.assertNotIn(b"get_files", first)
            self.assertIn(b"files", first)
            for _ in range(2):
                self.assertEqual(round_trip(seed, receiver), [b"get_have_pieces"])
            self.assertFalse((dest / "live.txt").exists())

            self.assertNotIn(b"get_files", round_trip(receiver, seed))
            self.assertEqual(round_trip(receiver, seed), [b"get_have_pieces"])

            # Selection changes availability (08 -> 02) before any pieces
            # arrive. Receiver must still pull from the same seed.
            before, bits = receiver.tree().availability()
            self.assertEqual(bits[0], 8)
            receiver.configure(replace(receiver.config, selected=("live.txt",)))
            waiting, bits = receiver.tree().availability()
            self.assertEqual(bits[0], 2)
            self.assertNotEqual(waiting, before)
            self.assertEqual(receiver.tree().root, root)
            self.assertNotIn(b"get_files", round_trip(receiver, seed))
            self.assertEqual((dest / "live.txt").read_bytes(), data)
            self.assertNotEqual(receiver.tree().availability()[0], before)
            self.assertEqual(round_trip(seed, receiver), [b"get_have_pieces"])

            # The remote's changed availability invalidates the settled tuple
            # even though the signed manifest root is unchanged.
            receiver.configure(replace(receiver.config, selected=()))
            (dest / "live.txt").unlink()
            receiver.scan()
            self.assertEqual(receiver.tree().root, root)
            self.assertNotIn(b"get_files", round_trip(seed, receiver))
            self.assertEqual(round_trip(seed, receiver), [b"get_have_pieces"])
            self.assertFalse((dest / "live.txt").exists())

            # A new signed root also invalidates the hint.
            (source / "new.txt").write_bytes(b"owner's new version")
            owner.scan()
            round_trip(receiver, owner)
            self.assertIn(b"get_files", round_trip(seed, receiver))
            self.assertEqual(seed.tree().root, owner.tree().root)

    def test_idle_same_root_reuses_remote_availability_across_connections(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp)
            owner_key = StandardKey.generate(version=2)
            read_key = StandardKey(owner_key.read_key)

            def make(name, key, peer_id, selective=False):
                root = work / name
                root.mkdir()
                store = Store(work / (name + "-state"))
                stack.callback(store.close)
                config = FolderConfig("1", key.key.decode(), name, str(root), selective=selective)
                store.put_folder(config)
                return root, Folder(config, store, peer_id, key=key)

            source, owner = make("source", owner_key, PEER)
            destination, receiver = make("destination", read_key, REMOTE_PEER, selective=True)
            old = source / "old.txt"
            old.write_bytes(b"previous contents")
            owner.scan()
            old.unlink()
            data = b"read-only selective transfer after a new local selection"
            (source / "live.txt").write_bytes(data)
            owner.scan()
            full = owner.tree()
            self.assertTrue(any(entry[b"main"][b"state"] == 2 for entry in full.entries.values()))
            remote_hash, _ = full.availability()

            last_paths = []

            def round_trip(owner_id=PEER, *, uploader=None, omit_bitlist=False, check_notice=False):
                requests = []
                last_paths.clear()

                case = self

                class ObservedSession(PeerSession):
                    def state(self, channel_id, channel, message, record_size):
                        kind = message.get(b"m")
                        if getattr(channel, "availability_exchanged", False):
                            case.assertNotIn(kind, (b"get_nodes", b"get_files", b"get_files_next", b"files"),
                                             "metadata reused the completed availability substream")
                        if kind == b"get_have_pieces" and channel.same_root:
                            channel.availability_exchanged = True
                        if kind in (b"get_files", b"get_have_pieces"):
                            requests.append((kind, message.get(b"prev_hash")))
                        if kind == b"get_files":
                            last_paths.extend(message[b"paths"])
                        if kind == b"get_have_pieces" and omit_bitlist:
                            digest, _ = channel.tree.availability()
                            self.tunnel.message(channel_id, {b"m": b"have_pieces", b"hash": digest,
                                                             b"prev_hash": message[b"prev_hash"]})
                            return
                        if kind == b"get_have_pieces" and channel.same_root and getattr(self, "seen_remote_availability", None) is None:
                            send = self.tunnel.message

                            def observe_reply(reply_channel, reply):
                                if reply.get(b"m") == b"have_pieces":
                                    case.assertEqual(reply[b"prev_hash"], bytes(20))
                                return send(reply_channel, reply)

                            self.tunnel.message = observe_reply
                            try:
                                return super().state(channel_id, channel, message, record_size)
                            finally:
                                self.tunnel.message = send
                        return super().state(channel_id, channel, message, record_size)

                client, server = socket.socketpair()

                def respond():
                    with server:
                        tunnel = Tunnel.accept(SocketWire(server, timeout=3, upload=uploader),
                                               lambda _: owner_key, owner_id)
                        with ObservedSession(tunnel, owner, b"source", incoming=True) as session:
                            try:
                                while True:
                                    session.receive()
                            except EOFError:
                                pass

                receiver.scan()
                with ThreadPoolExecutor(max_workers=1) as executor:
                    done = executor.submit(respond)
                    try:
                        with client:
                            tunnel = Tunnel(SocketWire(client, timeout=3), IPv4Address("127.0.0.1"),
                                            38380, read_key, peer_id=REMOTE_PEER, verbose=False)
                            with PeerSession(tunnel, receiver, b"destination", incoming=False) as session:
                                reconcile(session)
                                if check_notice:
                                    notice = {b"m": b"state_notify", b"tree_hash": full.root,
                                              b"have_pieces_hash": remote_hash}
                                    self.assertTrue(session.unchanged_selective_notice(notice))
                                    self.assertFalse(session.unchanged_selective_notice(
                                        {**notice, b"have_pieces_hash": b"X" * 20}))
                    finally:
                        done.result(timeout=5)
                return requests

            self.assertTrue(receiver.try_metadata_import(full.root))
            try:
                self.assertTrue(receiver.metadata_only_reader())
                self.assertFalse(receiver.try_metadata_import(full.root))
                self.assertTrue(receiver.try_metadata_import(b"Z" * 20))
                receiver.finish_metadata_import(b"Z" * 20)
                self.assertEqual(round_trip(), [])
                self.assertEqual(round_trip(b"Q" * 20), [])
                self.assertEqual(receiver.tree().entries, {})
            finally:
                receiver.finish_metadata_import(full.root)
            self.assertEqual(round_trip(), [(b"get_files", None)])
            self.assertEqual(receiver.tree().root, full.root)
            self.assertFalse((destination / "live.txt").exists())
            first = round_trip()
            self.assertEqual(round_trip(check_notice=True), [(b"get_have_pieces", remote_hash)])
            self.assertEqual(first, [(b"get_have_pieces", bytes(20))])

            # A second peer cannot borrow the original peer's checkpoint.
            self.assertEqual(round_trip(b"Q" * 20), [(b"get_have_pieces", bytes(20))])
            self.assertEqual(owner.peer_bitlist(REMOTE_PEER, full.root)[0], receiver.tree().availability()[0])
            # A hash-only reply from a new peer cannot borrow another peer's
            # bits. With no local demand the same signed root stays idle.
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True),
                             [(b"get_have_pieces", bytes(20))])
            self.assertFalse((destination / "live.txt").exists())
            omitted_hash, _ = owner.tree().availability()
            # Hash-only responses from this peer reuse the observed digest
            # and cannot manufacture or borrow compact counts.
            for _ in range(4):
                self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True),
                                 [(b"get_have_pieces", omitted_hash)])
            self.assertIsNone(receiver.peer_bitlist(b"R" * 20, full.root))
            paused_omitted, _ = owner.tree(allow_upload=False).availability()
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True, uploader=Mock(limit=0)),
                             [(b"get_have_pieces", omitted_hash)])
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True, uploader=Mock(limit=0)),
                             [(b"get_have_pieces", paused_omitted)])
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True),
                             [(b"get_have_pieces", paused_omitted)])
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True),
                             [(b"get_have_pieces", omitted_hash)])

            # Changing peer availability without changing the root invalidates
            # the settled checkpoint. The next request carries the new hash.
            paused_hash, _ = owner.tree(allow_upload=False).availability()
            self.assertNotEqual(remote_hash, paused_hash)
            self.assertEqual(round_trip(uploader=Mock(limit=0)),
                             [(b"get_have_pieces", remote_hash)])
            self.assertEqual(round_trip(uploader=Mock(limit=0)), [(b"get_have_pieces", paused_hash)])
            self.assertEqual(round_trip(), [(b"get_have_pieces", paused_hash)])

            # Selection changes demand, even though neither the root nor the
            # peer's availability hash changes. The transfer must still run.
            receiver.configure(replace(receiver.config, selected=("live.txt",)))
            # Local demand without a usable cached bitlist still falls back
            # to an authenticated manifest rather than inventing counts.
            self.assertEqual(round_trip(b"R" * 20, omit_bitlist=True),
                             [(b"get_have_pieces", omitted_hash), (b"get_files", None)])
            self.assertEqual((destination / "live.txt").read_bytes(), data)
            self.assertEqual(round_trip(), [(b"get_have_pieces", remote_hash)])

            (source / "new.txt").write_bytes(b"new signed manifest")
            owner.scan()
            changed_root = owner.tree().root
            self.assertTrue(receiver.try_metadata_import(changed_root))
            try:
                self.assertFalse(receiver.metadata_only_reader())
                self.assertEqual(round_trip(), [(b"get_have_pieces", bytes(20)), (b"get_files", None)])
            finally:
                receiver.finish_metadata_import(changed_root)
            self.assertEqual(last_paths, [b"/new.txt//"])
            self.assertEqual(receiver.tree().root, owner.tree().root)

            # An older peer may omit availability bits. The fallback must
            # open a fresh state channel and pull the complete signed snapshot.
            (source / "compat.txt").write_bytes(b"fallback")
            owner.scan()
            self.assertEqual(round_trip(omit_bitlist=True),
                             [(b"get_have_pieces", bytes(20)), (b"get_files", None)])
            self.assertEqual(set(last_paths), {b"/compat.txt//", b"/new.txt//", b"/live.txt//", b"/old.txt//"})
            self.assertEqual(receiver.tree().root, owner.tree().root)

            # Ordinary demand on the same signed snapshot must download
            # previously unselected data without a metadata query on the
            # availability stream (or any metadata query with valid bits).
            receiver.configure(replace(receiver.config, selective=False))
            self.assertFalse((destination / "compat.txt").exists())
            requests = round_trip()
            self.assertEqual([kind for kind, _ in requests], [b"get_have_pieces"])
            self.assertEqual((destination / "compat.txt").read_bytes(), b"fallback")
            self.assertEqual((destination / "new.txt").read_bytes(), b"new signed manifest")

    def test_same_root_flagged_availability_does_not_refetch_manifest(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            work = Path(temp).resolve()
            owner_key = StandardKey.generate(version=2)
            read_key = StandardKey(owner_key.read_key)

            def make(name, key, peer_id, selective=False):
                root = work / name
                root.mkdir()
                store = Store(work / (name + "-state"))
                stack.callback(store.close)
                config = FolderConfig("1", key.key.decode(), name, str(root), selective=selective)
                store.put_folder(config)
                return root, Folder(config, store, peer_id, key=key)

            source, owner = make("source", owner_key, PEER)
            destination, receiver = make("destination", read_key, REMOTE_PEER, selective=True)
            (source / "dir").mkdir()
            (source / "dir" / "empty.txt").write_bytes(b"")
            (source / "live.txt").write_bytes(b"kept unselected")
            owner.scan()
            full = owner.tree()

            def mutate(bits):
                bits = bytearray(bits)
                offset = 0
                while offset < len(bits):
                    base = bits[offset] & 0x0F
                    bits[offset] |= 0x70
                    offset += 9 if base == 4 else 1
                return bytes(bits)

            def round_trip(*, flagged=False):
                requests = []

                class ObservedSession(PeerSession):
                    def state(self, channel_id, channel, message, record_size):
                        kind = message.get(b"m")
                        if kind in (b"get_files", b"get_have_pieces"):
                            requests.append(kind)
                        if kind == b"get_have_pieces" and flagged:
                            availability, bits = (channel.tree or self.tree).availability()
                            previous = message.get(b"prev_hash", bytes(20))
                            bits = mutate(bits) if bits else bits
                            digest = self.folder.key.hash_fn(channel.tree.root + bits) if bits else availability
                            response = {b"m": b"have_pieces", b"hash": digest, b"prev_hash": previous}
                            if bits and digest != previous:
                                response[b"bitlist"] = bits
                            self.tunnel.message(channel_id, response)
                            return
                        return super().state(channel_id, channel, message, record_size)

                client, server = socket.socketpair()

                def respond():
                    with server:
                        tunnel = Tunnel.accept(SocketWire(server, timeout=5),
                                               lambda _: owner_key, PEER)
                        with ObservedSession(tunnel, owner, b"source", incoming=True) as session:
                            try:
                                while True:
                                    session.receive()
                            except EOFError:
                                pass

                receiver.scan()
                with ThreadPoolExecutor(max_workers=1) as executor:
                    done = executor.submit(respond)
                    try:
                        with client:
                            tunnel = Tunnel(SocketWire(client, timeout=5), IPv4Address("127.0.0.1"),
                                            38380, read_key, peer_id=REMOTE_PEER, verbose=False)
                            with PeerSession(tunnel, receiver, b"destination", incoming=False) as session:
                                reconcile(session)
                    finally:
                        done.result(timeout=5)
                return requests

            self.assertEqual(round_trip(), [b"get_files"])
            self.assertEqual(receiver.tree().root, full.root)
            self.assertNotEqual(receiver.tree().availability()[0], full.availability()[0])
            for _ in range(5):
                self.assertEqual(round_trip(flagged=True), [b"get_have_pieces"])
            self.assertFalse((destination / "live.txt").exists())

    def test_availability_encoder_prefers_unselected_over_complete(self):
        entries = {
            (b"empty.txt",): {b"main": {b"state": 1, b"type": 1, b"npieces": 0}, b"have": 0},
            (b"kept.bin",): {b"main": {b"state": 1, b"type": 1, b"npieces": 2}, b"have": 2},
            (b"gone.txt",): {b"main": {b"state": 2, b"type": 1, b"npieces": 1}, b"have": 0},
        }
        tree = Tree(entries, unselected=((b"empty.txt",), (b"kept.bin",)))
        self.assertEqual(tree.availability()[1], b"\x08\x02\x08")


class ClientTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp = stack.enter_context(TemporaryDirectory())
        self.folder = Path(temp)
        self.client = Client(ADDRESS, PORT, READ_KEY, peer_id=PEER)
        stack.enter_context(redirect_stdout(StringIO()))
        self.transport = stack.enter_context(patch("rustle_sync.client.transport", return_value=nullcontext(Mock())))

    def test_list_signed_snapshot(self):
        with patch("rustle_sync.client.open_share", return_value=snapshot(b"original")):
            self.assertEqual(self.client.list_files(), [RemoteFile("demo.bin", 8, 1, 1)])

    def test_list_entries_includes_dirs_and_deleted_tombstones(self):
        dir_entry, dir_leaf = signed_dir([b"empty_dir"], perm=0o750, mtime=1700000100)
        live_entry, live_leaf = signed_file(b"hello", name=b"live.txt", perm=0o755, mtime=1700000200)
        del_entry, del_leaf = signed_file(b"gone", name=b"old.txt", state=2, mtime=1700000300)
        tree = Tree({
            (b"empty_dir",): dir_entry, (b"live.txt",): live_entry, (b"old.txt",): del_entry,
        }).root
        tunnel = Mock()
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": {
                b"empty_dir": dir_leaf, b"live.txt": live_leaf, b"old.txt": del_leaf,
            }}}},
            {b"files": [dir_entry, live_entry, del_entry]},
        ]
        with patch("rustle_sync.client.open_share", return_value=(tunnel, b"stat", PUBLIC, tree)):
            entries = self.client.list_entries(include_deleted=True)
        self.assertEqual(entries, [
            RemoteEntry("empty_dir", 2, 1, 0, 0, 0, mtime=1700000100, perm=0o750),
            RemoteEntry("live.txt", 1, 1, 5, 1, 1, mtime=1700000200, perm=0o755),
            RemoteEntry("old.txt", 1, 2, 4, 1, 0, mtime=1700000300, perm=0o644),
        ])

    def test_signed_nested_file_from_paginated_directory(self):
        data = b"nested content"
        entry, _ = signed_file(data)
        entry[b"main"][b"path"] = [b"folder", NAME]
        digest = codec.sha(codec.encode(entry[b"main"]))
        entry[b"sig"] = SIGNING.sign(digest)
        empty_entry, empty_digest = signed_file(b"", name=b"empty")
        summary = codec.sha(b"folder manifest")
        directory = codec.sha(summary + codec.sha(digest))
        tree = codec.sha(empty_digest + directory)
        tunnel = Mock()
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": {b"empty": empty_digest}, b"more": 1}}},
            {b"nodes": {b"/": {b"offset": 1, b"children": {b"folder": directory}}}},
            {b"files": [empty_entry], b"more": 1},
            {b"files": [entry]},
            {b"nodes": {b"/folder/": {b"offset": 0, b"children": {NAME: digest}, b"file": summary}}},
        ]
        with patch("rustle_sync.client.open_share", return_value=(tunnel, b"stat", PUBLIC, tree)):
            self.assertEqual(self.client.list_files(), [
                RemoteFile("empty", 0, 0, 0), RemoteFile("folder/demo.bin", len(data), 1, 1),
            ])

    def test_reconnect_pulls_changed_content(self):
        with patch("rustle_sync.download.open_share", side_effect=[snapshot(b"old"), snapshot(b"updated")]):
            self.assertEqual(self.client.pull(self.folder), 1)
            self.assertEqual((self.folder / "demo.bin").read_bytes(), b"old")
            restarted = Client(ADDRESS, PORT, READ_KEY, peer_id=self.client.peer_id)
            self.assertEqual(restarted.pull(self.folder), 1)
            self.assertEqual((self.folder / "demo.bin").read_bytes(), b"updated")
        self.assertEqual(self.transport.call_count, 2)

    def test_pull_installs_precise_signed_posix_acl_mode(self):
        data = b"content with precise permissions"
        directory, _ = signed_dir([b"dir"], perm=0o755)
        file, _ = signed_file(data, path=[b"dir", NAME], perm=0o644)
        for entry, perm in ((directory, 0o750), (file, 0o640)):
            entry[b"main"][b"acl"] = [
                {b"type": 0, b"perm": perm, b"uid": 42, b"gid": 43, b"un": b"owner", b"gn": b"group"}
            ]
            entry[b"sig"] = SIGNING.sign(codec.sha(codec.encode(entry[b"main"])))
        tree = Tree({(b"dir",): directory, (b"dir", NAME): file})
        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.open.return_value = b"data"
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": tree.children[()]}}},
            {b"files": [directory, file]},
            {b"nodes": {b"/dir/": {b"offset": 0, b"children": tree.children[(b"dir",)],
                                  b"file": tree.leaves[(b"dir",)]}}},
        ]
        tunnel.record.return_value = {b"data": data, b"meta": codec.encode({b"info": metadata(data)})}
        with patch("rustle_sync.download.open_share", return_value=(tunnel, b"stat", PUBLIC, tree.root)):
            self.assertEqual(self.client.pull(self.folder), 1)
        target = self.folder / "dir" / os.fsdecode(NAME)
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertEqual(target.parent.stat().st_mode & 0o777, 0o750)

    def test_pull_creates_dirs_preserves_metadata_and_applies_deletes(self):
        stale_dir = self.folder / "removed_dir"
        stale_dir.mkdir()
        (stale_dir / "gone.bin").write_bytes(b"old")
        keep_local = self.folder / "untracked.txt"
        keep_local.write_bytes(b"keep")

        dir_entry, dir_leaf = signed_dir([b"sub"], perm=0o750, mtime=1700001000)
        empty_dir_entry, empty_dir_leaf = signed_dir([b"empty_dir"], perm=0o755, mtime=1700001100)
        file_entry, file_leaf = signed_file(
            b"executable", path=[b"sub", b"run.sh"], perm=0o755, mtime=1700001200,
        )
        del_file_entry, del_file_leaf = signed_file(b"old", path=[b"removed_dir", b"gone.bin"], state=2)
        del_dir_entry, del_dir_leaf = signed_dir([b"removed_dir"], state=2)

        sub_hash = codec.sha(dir_leaf + codec.sha(file_leaf))
        del_dir_hash = codec.sha(del_dir_leaf + codec.sha(del_file_leaf))
        tree = Tree({
            (b"empty_dir",): empty_dir_entry,
            (b"removed_dir",): del_dir_entry,
            (b"removed_dir", b"gone.bin"): del_file_entry,
            (b"sub",): dir_entry,
            (b"sub", b"run.sh"): file_entry,
        }).root

        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.open.return_value = b"data"
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": {
                b"empty_dir": empty_dir_leaf, b"removed_dir": del_dir_hash, b"sub": sub_hash,
            }}}},
            {b"files": [empty_dir_entry, dir_entry, file_entry, del_dir_entry, del_file_entry]},
            {b"nodes": {b"/sub/": {b"offset": 0, b"children": {b"run.sh": file_leaf}, b"file": dir_leaf}}},
            {b"nodes": {b"/removed_dir/": {
                b"offset": 0, b"children": {b"gone.bin": del_file_leaf}, b"file": del_dir_leaf,
            }}},
        ]
        tunnel.record.return_value = {
            b"data": b"executable", b"meta": codec.encode({b"info": metadata(b"executable")}),
        }

        with patch("rustle_sync.download.open_share", return_value=(tunnel, b"stat", PUBLIC, tree)):
            self.assertEqual(self.client.pull(self.folder, delete=True), 1)

        self.assertTrue((self.folder / "empty_dir").is_dir())
        run_sh = self.folder / "sub" / "run.sh"
        self.assertEqual(run_sh.read_bytes(), b"executable")
        self.assertEqual(run_sh.stat().st_mode & 0o777, 0o755)
        self.assertEqual(int(run_sh.stat().st_mtime), 1700001200)
        self.assertEqual(int((self.folder / "sub").stat().st_mtime), 1700001000)
        self.assertFalse((stale_dir / "gone.bin").exists())
        self.assertFalse(stale_dir.exists())
        self.assertTrue(keep_local.exists())

    def test_unanswered_file_login_reopens_once_on_the_same_tunnel(self):
        login = {b"f": b"fixture", b"sig": b"signed entry"}
        request = MAGIC + codec.frame(login)
        cases = [
            ([SubstreamClosed(), request], True, 2, None),
            ([SubstreamClosed(), SubstreamClosed()], True, 2, SubstreamClosed),
            ([SubstreamClosed()], False, 1, SubstreamClosed),
            ([EOFError()], True, 1, EOFError),
            ([MAGIC[:3], SubstreamClosed()], True, 1, SubstreamClosed),
            ([MAGIC + codec.frame({b"f": b"different"})], True, 1, ValueError),
        ]
        for frames, retry, count, failure in cases:
            with self.subTest(count=count, failure=failure), patch("rustle_sync.resume.time.sleep"):
                tunnel = Mock()
                tunnel.open.side_effect = [b"orig", b"next"]
                tunnel.substream_buffer.side_effect = lambda _: bytearray()
                tunnel.append_substream.side_effect = bytearray.extend
                tunnel.receive.side_effect = frames
                with self.assertRaises(failure) if failure else nullcontext():
                    stream = PieceStream(tunnel, login, 1, retry_closed=retry)
                    self.assertEqual(stream.channel, b"next")
                self.assertEqual(tunnel.open.call_count, count)
                self.assertEqual([c.args for c in tunnel.mux.call_args_list[:count]],
                                 [(3, ch, request) for ch in [b"orig", b"next"][:count]])

    def test_pull_auto_selects_v2_and_cleans_stage_for_file_over_v3_threshold(self):
        size = 1200 * 1024 + 5
        data = ((bytes(range(256)) * 4096) * 2)[:size]
        entry, digest = signed_file(data, name=b"big.bin", perm=0o600, mtime=1700004000)
        info = metadata(data)

        client_tunnel, server_tunnel, close = make_tunnel_pair()
        self.addCleanup(close)
        errors = []

        def run_server():
            try:
                proto = serve_file(server_tunnel, b"big.bin", entry, data, info)
                self.assertEqual(proto, 2)
            except BaseException as exc:
                errors.append(exc)

        client_tunnel.expect = Mock(side_effect=[
            {b"nodes": {b"/": {b"offset": 0, b"children": {b"big.bin": digest}}}},
            {b"files": [entry]},
        ])
        client_tunnel.message = Mock()
        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()
        cache = self.folder / "v2cache"
        with patch("rustle_sync.download.open_share", return_value=(client_tunnel, b"stat", PUBLIC, codec.sha(digest))):
            count = self.client.pull(self.folder / "out", cache=cache)
        thread.join(timeout=15)
        self.assertFalse(errors, f"Server errors: {errors}")
        self.assertEqual(count, 1)
        out_file = self.folder / "out" / "big.bin"
        self.assertEqual(out_file.read_bytes(), data)
        self.assertEqual(out_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(int(out_file.stat().st_mtime), 1700004000)
        self.assertEqual(len(list(cache.glob("cli-*.stage.sqlite3"))), 1)
        self.assertFalse(out_file.parent.joinpath(*map(os.fsdecode, staged_path((b"big.bin",)))).exists())

    def test_accepts_signed_empty_file_without_opening_data_stream(self):
        opening = snapshot(b"")
        with patch("rustle_sync.download.open_share", return_value=opening):
            self.assertEqual(self.client.pull(self.folder), 1)
        self.assertEqual((self.folder / "demo.bin").read_bytes(), b"")
        opening[0].open.assert_not_called()

    def test_rejects_bad_download_before_replace(self):
        target = self.folder / "demo.bin"
        target.write_bytes(b"existing")
        opening = snapshot(b"test")
        opening[0].record.return_value[b"data"] = b"TEST"
        with patch("rustle_sync.download.open_share", return_value=opening):
            with self.assertRaisesRegex(ValueError, "piece hashes"):
                self.client.pull(self.folder)
        self.assertEqual(target.read_bytes(), b"existing")

    def test_resume_reuses_piece_and_partial_block_after_reconnect(self):
        data = bytes(range(256)) * 180 + b"tail"
        entry, digest = signed_file(data)
        tunnel = Mock(share=bytes(20))
        tunnel.expect.return_value = {b"files": [entry]}
        first, second = Mock(channel=b"file"), Mock(channel=b"file")
        for stream in (first, second):
            stream.metadata.return_value = metadata(data)
            stream.available_pieces.return_value = range(entry[b"main"][b"npieces"])
            stream.block.side_effect = lambda index, start, size: data[
                index * PIECE_SIZE + start:index * PIECE_SIZE + min(start + 8192, size)
            ]
        output, cache = self.folder / "files", self.folder / "cache"
        with (
            patch("rustle_sync.resume.open_share", return_value=(tunnel, b"stat", PUBLIC, codec.sha(digest))),
            patch("rustle_sync.resume.PieceStream", side_effect=[first, second]),
        ):
            resume(Mock(), ADDRESS, PORT, READ_KEY, NAME, output, cache, None, 5)
            self.assertFalse((output / "demo.bin").exists())
            self.assertEqual(self.client.resume(NAME, output, cache).read_bytes(), data)
        self.assertEqual(second.block.call_args_list[0].args, (1, 8192, len(data) - PIECE_SIZE))

    def test_resume_nested_path_computes_nul_joined_info_hash(self):
        data = b"nested resume payload"
        entry, digest = signed_file(data, path=[b"dir", b"sub", b"item.bin"])
        tunnel = Mock(share=bytes(20))
        tunnel.expect.return_value = {b"files": [entry]}
        stream = Mock(channel=b"file")
        stream.metadata.return_value = metadata(data)
        stream.available_pieces.return_value = range(entry[b"main"][b"npieces"])
        stream.block.return_value = data
        output, cache = self.folder / "files", self.folder / "cache"
        with (
            patch("rustle_sync.resume.open_share", return_value=(tunnel, b"stat", PUBLIC, codec.sha(digest))),
            patch("rustle_sync.resume.PieceStream", return_value=stream) as factory,
        ):
            out = self.client.resume("dir/sub/item.bin", output, cache)
        self.assertEqual(out, output / "dir" / "sub" / "item.bin")
        self.assertEqual(out.read_bytes(), data)
        login = factory.call_args.args[1]
        self.assertEqual(login[b"f"], b"dir/sub/item.bin")
        self.assertEqual(login[b"i"], codec.sha(bytes(20) + b"dir\0sub\0item.bin" + entry[b"main"][b"hash"]))

    def test_resume_reconnects_once_after_peer_closes_stream(self):
        output, cache = self.folder / "files", self.folder / "cache"
        target = output / "demo.bin"
        with (
            patch("rustle_sync.client.resume", side_effect=[EOFError("closed stream"), target]) as resume_call,
            patch("rustle_sync.client.time.sleep"),
        ):
            self.assertEqual(self.client.resume(NAME, output, cache), target)
        self.assertEqual(self.transport.call_count, 2)
        self.assertEqual(resume_call.call_args_list[0], resume_call.call_args_list[1])

    def test_publish_rejects_tunnel_authenticated_for_another_share(self):
        source = self.folder / "wrong-share.txt"
        source.write_bytes(b"must not publish")
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel = Mock(peer=PEER, share=bytes(20))
        self.assertNotEqual(tunnel.share, StandardKey(WRITE_KEY).share)
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state") as opening,
        ):
            with self.assertRaisesRegex(ValueError, "authenticated writable share"):
                writer.publish(source)
        opening.assert_not_called()
        tunnel.message.assert_not_called()

    def test_publish_same_path_requires_opt_in_and_increments_version(self):
        source = self.folder / "demo.bin"
        source.write_bytes(b"new content")
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel, state, _, tree = snapshot(b"original")
        tunnel.share = StandardKey(WRITE_KEY).share
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state", return_value=(state, PUBLIC, tree)),
            patch("rustle_sync.publish.serve_file") as serve,
            patch("rustle_sync.publish.time.time", return_value=100),
        ):
            root, manifest = tunnel.expect.side_effect
            tunnel.expect.side_effect = [root, manifest, root, manifest]
            with self.assertRaisesRegex(ValueError, "already exists"):
                writer.publish(source)
            self.assertTrue(writer.publish(source, replace=True))
        _, name, entry, data, _ = serve.call_args.args
        self.assertEqual(name, NAME)
        self.assertEqual(data, b"new content")
        self.assertEqual(entry[b"main"][b"time"], 101)
        self.assertEqual(entry[b"main"][b"otime"], 5)
        PUBLIC.verify(entry[b"sig"], codec.sha(codec.encode(entry[b"main"])))

    def test_publish_over_deleted_tombstone_without_replace(self):
        source = self.folder / "demo.bin"
        source.write_bytes(b"recreated")
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        old_del, old_digest = signed_file(b"original", state=2, time_val=200, otime=7)
        tunnel = Mock(peer=PEER, share=StandardKey(WRITE_KEY).share)
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": {NAME: old_digest}}}},
            {b"files": [old_del]},
        ]
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, codec.sha(old_digest))),
            patch("rustle_sync.publish.serve_file") as serve,
            patch("rustle_sync.publish.time.time", return_value=150),
        ):
            self.assertTrue(writer.publish(source, replace=False))
        _, _, entry, _, _ = serve.call_args.args
        self.assertEqual(entry[b"main"][b"state"], 1)
        self.assertEqual(entry[b"main"][b"time"], 201)
        self.assertEqual(entry[b"main"][b"otime"], 8)

    def test_publish_zero_byte_and_nested_file_creates_parent_dirs(self):
        source = self.folder / "empty.txt"
        source.write_bytes(b"")
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel = Mock(peer=PEER, share=StandardKey(WRITE_KEY).share)
        tunnel.expect.side_effect = [{b"nodes": {b"/": {b"offset": 0, b"children": {}}}}]
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, bytes(20))),
            patch("rustle_sync.publish.serve_file") as serve,
            patch("rustle_sync.publish.time.time", return_value=500),
        ):
            self.assertTrue(writer.publish(source, remote_path="a/b/empty.txt"))
        serve.assert_not_called()
        sent_msg = tunnel.message.call_args_list[-1].args[1]
        files = sent_msg[b"files"]
        self.assertEqual([e[b"main"][b"path"] for e in files], [
            [b"a"], [b"a", b"b"], [b"a", b"b", b"empty.txt"],
        ])
        self.assertEqual([e[b"main"][b"type"] for e in files], [2, 2, 1])
        empty_main = files[2][b"main"]
        self.assertEqual(empty_main[b"size"], 0)
        self.assertNotIn(b"hash", empty_main)
        self.assertNotIn(b"npieces", empty_main)
        self.assertNotIn(b"have", files[2])

    def test_publish_directory_walks_tree_skips_dot_sync_and_serves_files(self):
        tree_dir = self.folder / "pkg"
        (tree_dir / "nested" / "empty_sub").mkdir(parents=True)
        (tree_dir / ".sync").mkdir()
        (tree_dir / ".sync" / "ID").write_bytes(b"ignored")
        (tree_dir / "zero.txt").write_bytes(b"")
        (tree_dir / "nested" / "hello.txt").write_bytes(b"hello world")

        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.expect.side_effect = [{b"nodes": {b"/": {b"offset": 0, b"children": {}}}}]
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, bytes(20))),
            patch("rustle_sync.publish.serve_files") as serve_batch,
        ):
            published = writer.publish(tree_dir)
        self.assertEqual(published, 5)
        sent_files = tunnel.message.call_args_list[-1].args[1][b"files"]
        self.assertEqual([e[b"main"][b"path"] for e in sent_files], [
            [b"pkg"],
            [b"pkg", b"nested"],
            [b"pkg", b"nested", b"empty_sub"],
            [b"pkg", b"zero.txt"],
            [b"pkg", b"nested", b"hello.txt"],
        ])
        served_items = serve_batch.call_args.args[1]
        self.assertEqual(len(served_items), 1)
        self.assertEqual(served_items[0][0], b"pkg/nested/hello.txt")
        self.assertEqual(served_items[0][2], b"hello world")

    def test_bulk_publish_uses_one_offer_per_state_and_fences_intermediate_pages(self):
        pkg = self.folder / "bulk"
        pkg.mkdir()
        for index in range(300):
            (pkg / f"note-{index:04}.txt").write_bytes(b"payload" if index % 64 == 0 else b"")
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.expect.return_value = {b"nodes": {b"/": {b"offset": 0, b"children": {}}}}
        events = []
        def sent(channel, value):
            if value.get(b"m") == b"files":
                events.append(("offer", channel, len(value[b"files"])))
        tunnel.message.side_effect = sent
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel) as factory,
            patch("rustle_sync.publish.open_state", side_effect=[
                (b"pre", PUBLIC, bytes(20)), (b"one", PUBLIC, bytes(20)),
                (b"two", PUBLIC, bytes(20)), (b"three", PUBLIC, bytes(20)),
            ]),
            patch("rustle_sync.publish.serve_files",
                  side_effect=lambda tunnel, items, **kw: events.append(("serve", len(items)))),
            patch("rustle_sync.publish._confirm_publish_window",
                  side_effect=lambda tunnel, material, root, window: events.append(("confirm", len(window)))),
        ):
            self.assertEqual(writer.publish(pkg), 301)
        self.assertEqual(factory.call_count, 4)
        self.assertTrue(all(call.kwargs["peer_id"] == PEER for call in factory.call_args_list))
        self.assertEqual(events, [
            ("offer", b"one", 128), ("serve", 2), ("confirm", 128),
            ("offer", b"two", 128), ("serve", 2), ("confirm", 128),
            ("offer", b"three", 45), ("serve", 1), ("confirm", 301),
        ])

    def test_bulk_publish_confirmation_requires_exact_signed_version(self):
        from rustle_sync.publish import _confirm_publish_window
        material = StandardKey(WRITE_KEY)
        desired, leaf = signed_file(b"wanted")
        other, _ = signed_file(b"older")
        tunnel = Mock()
        with (
            patch("rustle_sync.publish.open_state", return_value=(b"state", PUBLIC, bytes(20))),
            patch("rustle_sync.publish.node_children", return_value={NAME: leaf}),
            patch("rustle_sync.publish._inspect_remote_branch", side_effect=[
                {(NAME,): other}, {(NAME,): desired},
            ]) as snapshot,
            patch("rustle_sync.publish.time.sleep"),
        ):
            _confirm_publish_window(tunnel, material, bytes(20), [desired])
        self.assertEqual(snapshot.call_count, 2)
        with (
            patch("rustle_sync.publish.open_state", return_value=(b"state", PUBLIC, bytes(20))),
            patch("rustle_sync.publish.node_children", return_value={NAME: leaf}),
            patch("rustle_sync.publish._inspect_remote_branch", return_value={(NAME,): other}),
            patch("rustle_sync.publish.time.monotonic", side_effect=[0, 21]),
        ):
            with self.assertRaisesRegex(TimeoutError, "commit the signed publish window"):
                _confirm_publish_window(tunnel, material, bytes(20), [desired])

    def test_delete_file_and_recursive_directory(self):
        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        dir_entry, dir_leaf = signed_dir([b"folder"], time_val=100, otime=2)
        child_entry, child_leaf = signed_file(b"data", path=[b"folder", b"a.bin"], time_val=110, otime=3)
        folder_hash = codec.sha(dir_leaf + codec.sha(child_leaf))
        tree = codec.sha(folder_hash)

        def make_tunnel():
            t = Mock(peer=PEER, share=bytes(20))
            t.expect.side_effect = [
                {b"nodes": {b"/": {b"offset": 0, b"children": {b"folder": folder_hash}}}},
                {b"files": [dir_entry, child_entry]},
                {b"nodes": {b"/folder/": {b"offset": 0, b"children": {b"a.bin": child_leaf}, b"file": dir_leaf}}},
            ]
            return t

        with (
            patch("rustle_sync.publish.Tunnel", side_effect=[make_tunnel(), make_tunnel()]),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, tree)),
            patch("rustle_sync.publish.time.time", return_value=120),
        ):
            with self.assertRaisesRegex(ValueError, "not empty"):
                writer.delete("folder")
            removed = writer.delete("folder", recursive=True)
        self.assertEqual(removed, 2)

    def test_list_and_pull_symlinks_and_xattrs_with_delete(self):
        # Local stale symlink that should be deleted when delete=True
        stale_link = self.folder / "old_link"
        os.symlink(b"gone", stale_link)

        file_data = b"body with xattr"
        xattr_data = b"custom-meta-123"
        file_entry, file_leaf = signed_file(file_data, name=b"xattr.dat")
        xattr_entry, xattr_leaf = signed_xattr([b"xattr.dat", b"user.rsl_fixture"], xattr_data)
        link_entry, link_leaf = signed_symlink([b"rel_link"], b"xattr.dat")
        del_link_entry, del_link_leaf = signed_symlink([b"old_link"], b"gone", state=2)

        file_node_hash = codec.sha(file_leaf + codec.sha(xattr_leaf))
        tree = Tree({
            (b"old_link",): del_link_entry,
            (b"rel_link",): link_entry,
            (b"xattr.dat",): file_entry,
            (b"xattr.dat", b"user.rsl_fixture"): xattr_entry,
        }).root

        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.open.return_value = b"data"
        tunnel.expect.side_effect = [
            {b"nodes": {b"/": {b"offset": 0, b"children": {
                b"old_link": del_link_leaf, b"rel_link": link_leaf, b"xattr.dat": file_node_hash,
            }}}},
            {b"files": [del_link_entry, link_entry, file_entry, xattr_entry]},
            {b"nodes": {b"/xattr.dat/": {
                b"offset": 0, b"children": {b"user.rsl_fixture": xattr_leaf}, b"file": file_leaf,
            }}},
        ]
        tunnel.record.side_effect = [
            {b"data": file_data, b"meta": codec.encode({b"info": metadata(file_data)})},
        ]
        xattr_stream = Mock(channel=b"xattr")
        xattr_stream.metadata.return_value = metadata(xattr_data)
        xattr_stream.block.return_value = xattr_data

        with (
            patch("rustle_sync.download.open_share", return_value=(tunnel, b"stat", PUBLIC, tree)),
            patch("rustle_sync.resume.PieceStream", return_value=xattr_stream),
        ):
            self.assertEqual(self.client.pull(self.folder, delete=True), 1)

        self.assertTrue((self.folder / "rel_link").is_symlink())
        self.assertEqual(os.readlink(os.fsencode(self.folder / "rel_link")), b"xattr.dat")
        self.assertFalse(stale_link.is_symlink())
        self.assertEqual(
            _getxattr(self.folder / "xattr.dat", b"user.rsl_fixture", follow_symlinks=False),
            xattr_data,
        )

    def test_publish_symlink_and_directory_with_symlinks_and_xattrs(self):
        link = self.folder / "rel"
        os.symlink(b"sub/target.txt", link)
        abs_link = self.folder / "abs"
        os.symlink(self.folder / "in-share.txt", abs_link)

        writer = Client(ADDRESS, PORT, WRITE_KEY, peer_id=PEER)
        tunnel = Mock(peer=PEER, share=bytes(20))
        tunnel.expect.side_effect = [{b"nodes": {b"/": {b"offset": 0, b"children": {}}}}]
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, bytes(20))),
        ):
            self.assertTrue(writer.publish(link, remote_path="nested/rel"))
            with self.assertRaisesRegex(ValueError, "relative path"):
                writer.publish(abs_link)
        sent = tunnel.message.call_args_list[-1].args[1][b"files"]
        self.assertEqual([e[b"main"][b"path"] for e in sent], [[b"nested"], [b"nested", b"rel"]])
        self.assertEqual(sent[1][b"main"][b"type"], 3)
        self.assertEqual(sent[1][b"main"][b"link"], b"sub/target.txt")
        self.assertNotIn(b"perm", sent[1][b"main"])
        self.assertNotIn(b"mtime", sent[1][b"main"])

        # Directory publish with symlink + StreamsList xattr
        pkg = self.folder / "pkg_full"
        (pkg / ".sync").mkdir(parents=True)
        (pkg / ".sync" / "StreamsList").write_bytes(b"# comment\nuser.rsl_*\n!user.rsl_skip\n")
        sample = pkg / "item.bin"
        sample.write_bytes(b"payload")
        _setxattr(sample, b"user.rsl_keep", b"xval", follow_symlinks=False)
        _setxattr(sample, b"user.rsl_skip", b"ignored", follow_symlinks=False)
        os.symlink(b"item.bin", pkg / "alias")

        tunnel2 = Mock(peer=PEER, share=bytes(20))
        tunnel2.expect.side_effect = [{b"nodes": {b"/": {b"offset": 0, b"children": {}}}}]
        with (
            patch("rustle_sync.publish.Tunnel", return_value=tunnel2),
            patch("rustle_sync.publish.open_state", return_value=(b"stat", PUBLIC, bytes(20))),
            patch("rustle_sync.publish.serve_files") as serve_batch,
        ):
            published = writer.publish(pkg)
        self.assertEqual(published, 4)
        sent2 = tunnel2.message.call_args_list[-1].args[1][b"files"]
        self.assertEqual([(e[b"main"][b"type"], e[b"main"][b"path"]) for e in sent2], [
            (2, [b"pkg_full"]),
            (3, [b"pkg_full", b"alias"]),
            (1, [b"pkg_full", b"item.bin"]),
            (5, [b"pkg_full", b"item.bin", b"user.rsl_keep"]),
        ])
        served_names = [item[0] for item in serve_batch.call_args.args[1]]
        self.assertEqual(served_names, [b"pkg_full/item.bin", b"pkg_full/item.bin/user.rsl_keep"])

    def test_stream_rules_parsing(self):
        rules = StreamRules(b"\xef\xbb\xbf# header\n  user.rsl_* \n!user.rsl_secret\nuser.exact?\n")
        self.assertTrue(rules.includes(b"user.rsl_tag"))
        self.assertFalse(rules.includes(b"user.rsl_secret"))
        self.assertTrue(rules.includes(b"user.exact1"))
        self.assertFalse(rules.includes(b"user.other"))
        self.assertFalse(StreamRules().includes(b"user.rsl_tag"))


class StreamingWireTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp = stack.enter_context(TemporaryDirectory())
        self.folder = Path(temp)
        stack.enter_context(redirect_stdout(StringIO()))

    def test_pipelined_v2_multi_block_metadata_heartbeat_and_concurrent_serve_files(self):
        data_a = os.urandom(700 * 1024 + 17)
        info_a = metadata(data_a, piece_size_override=1024)
        self.assertGreater(len(codec.encode(info_a)), METADATA_BLOCK_SIZE)
        main_a = {
            b"path": [b"dir", b"multi_meta.bin"], b"state": 1, b"type": 1, b"size": len(data_a),
            b"hash": codec.sha(info_a[b"pieces"]), b"npieces": len(info_a[b"pieces"]) // 20,
            b"perm": 0o640, b"mtime": 1700003000, b"owner": PEER, b"time": 100, b"otime": 1,
        }
        entry_a = {b"main": main_a, b"have": main_a[b"npieces"], b"sig": SIGNING.sign(codec.sha(codec.encode(main_a)))}

        data_b = b"small v3 file payload"
        info_b = metadata(data_b)
        entry_b, _ = signed_file(data_b, path=[b"dir", b"small.txt"])

        client_tunnel, server_tunnel, close = make_tunnel_pair()
        self.addCleanup(close)
        errors = []

        def run_server():
            try:
                server_tunnel.ping()
                serve_files(server_tunnel, [
                    (b"dir/multi_meta.bin", entry_a, data_a, info_a),
                    (b"dir/small.txt", entry_b, data_b, info_b),
                ])
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()

        out_dir = self.folder / "out"
        cache_dir = self.folder / "cache"
        out_a, _ = download_v2(
            client_tunnel, entry_a, out_dir, cache_dir, preserve_metadata=True,
        )
        self.assertEqual(out_a.read_bytes(), data_a)
        self.assertEqual(out_a.stat().st_mode & 0o777, 0o640)
        self.assertEqual(int(out_a.stat().st_mtime), 1700003000)

        ch = client_tunnel.open()
        login_b = {
            b"f": b"dir/small.txt",
            b"i": codec.sha(client_tunnel.share + b"dir\0small.txt" + entry_b[b"main"][b"hash"]),
            b"p": client_tunnel.peer, b"s": client_tunnel.share, b"sig": entry_b[b"sig"],
        }
        client_tunnel.mux(3, ch, V3 + codec.frame(login_b))
        reply = client_tunnel.record(ch)
        client_tunnel.mux(4, ch)
        self.assertEqual(reply[b"data"], data_b)

        thread.join(timeout=15)
        self.assertFalse(errors, f"Server errors: {errors}")

    def test_heartbeat_wire_bytes_and_tunnel_error_frame(self):
        client_tunnel, server_tunnel, close = make_tunnel_pair()
        self.addCleanup(close)

        client_tunnel.ping()
        raw_ping = server_tunnel.read(10)
        self.assertEqual(raw_ping, bytes.fromhex("020000000a0500000000"))

        def send_err():
            op, ch, _ = server_tunnel.read_frame()
            self.assertEqual(op, 1)
            server_tunnel.mux(2, ch)
            server_tunnel.message(ch, {b"m": b"error", b"code": 300, b"message": b"clock skew"})

        t = threading.Thread(target=send_err, daemon=True)
        t.start()
        ch = client_tunnel.open()
        with self.assertRaisesRegex(ValueError, "code=300.*clock skew"):
            client_tunnel.expect(ch, b"root")
        t.join(timeout=5)


class PeerIdAndCliTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.folder = Path(stack.enter_context(TemporaryDirectory()))

    def test_cli_reports_installed_release_version(self):
        from rustle_sync import __version__
        from contextlib import redirect_stderr

        for flag in ("--version", "-V"):
            with self.subTest(flag=flag):
                with (
                    patch("sys.argv", ["rustle-sync", flag]),
                    redirect_stdout(StringIO()) as out,
                    redirect_stderr(StringIO()) as err,
                    self.assertRaises(SystemExit) as exit_status,
                ):
                    cli_main()
                self.assertEqual(exit_status.exception.code, 0)
                self.assertEqual(out.getvalue(), f"rustle-sync {__version__}\n")
                self.assertEqual(err.getvalue(), "")

    def test_cli_list_names_escape_without_collapsing_bytes(self):
        from rustle_sync.__main__ import _quoted_name

        for raw, expected in (
            (b"note.txt", "'note.txt'"),
            (b"a'b\t", "\"a'b\\t\""),
            (b"a'b\"c\n\\\x7f", "'a\\'b\"c\\n\\\\\\x7f'"),
            (b"a-\xfe", r"'a-\udcfe'"),
            (b"a-\xff", r"'a-\udcff'"),
            ("a-\ufffd".encode("utf-8"), "'a-�'"),
            ("文😀".encode("utf-8"), "'文😀'"),
            (b"\xf0\x9f", r"'\udcf0\udc9f'"),
            ("a\u2028b\u202e".encode("utf-8"), r"'a\u2028b\u202e'"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(_quoted_name(os.fsdecode(raw)), expected)

    def test_peer_id_generation_replaces_entire_first_byte(self):
        from rustle_sync.identity import generate_peer_id
        raw = bytes([0xff]) + bytes(range(19))
        with patch("rustle_sync.identity.token_bytes", return_value=raw) as rng:
            self.assertEqual(generate_peer_id(), bytes([0x20]) + raw[1:])
        rng.assert_called_once_with(20)

    def test_peer_id_persistence_hex_and_raw(self):
        id_file = self.folder / "state" / "peer.id"
        first = load_or_create_peer_id(id_file)
        self.assertEqual(len(first), 20)
        self.assertEqual(first[0], 0x20)
        self.assertEqual(load_or_create_peer_id(id_file), first)
        self.assertEqual(Client(ADDRESS, PORT, READ_KEY).peer_id[0], 0x20)

        c1 = Client(ADDRESS, PORT, READ_KEY, peer_id_file=id_file)
        c2 = Client(ADDRESS, PORT, READ_KEY, peer_id_file=id_file)
        self.assertEqual(c1.peer_id, first)
        self.assertEqual(c2.peer_id, first)

        raw_file = self.folder / "raw.id"
        raw_file.write_bytes(PEER)
        self.assertEqual(load_or_create_peer_id(raw_file), PEER)

    def test_cli_parses_new_flags_and_commands(self):
        key_file = self.folder / "share.key"
        key_file.write_bytes(WRITE_KEY)
        peer_file = self.folder / "peer.id"
        with (
            patch("rustle_sync.client.Client") as mock_client_cls,
            patch("sys.argv", [
                "rustle_sync", "cli", "--peer", f"{ADDRESS}:{PORT}",
                "--key-file", str(key_file),
                "--peer-id-file", str(peer_file),
                "delete", "a/b", "--recursive",
            ]),
            redirect_stdout(StringIO()) as out,
        ):
            mock_client_cls.return_value.delete.return_value = 3
            cli_main()
        mock_client_cls.assert_called_once_with(
            str(ADDRESS), PORT, WRITE_KEY, peer_id_file=peer_file, docker_network=None,
        )
        mock_client_cls.return_value.delete.assert_called_once_with("a/b", recursive=True)
        self.assertIn("Published 3 deletion tombstone(s)", out.getvalue())

    def test_top_level_commands_are_explicit(self):
        from contextlib import redirect_stderr
        from rustle_sync.__main__ import _build_parser

        _, subparsers = _build_parser()
        self.assertEqual(set(subparsers), {"hub", "serve", "cli", "decrypt", "migrate"})
        key_file = self.folder / "share.key"
        key_file.write_bytes(READ_KEY)

        for legacy_argv in (
            ["rustle_sync", str(ADDRESS), str(PORT), "--key-file", str(key_file), "list"],
            ["rustle_sync", "cli", str(ADDRESS), str(PORT), "--key-file", str(key_file), "list"],
            ["rustle_sync", "list"],
        ):
            with self.subTest(argv=legacy_argv), patch("sys.argv", legacy_argv), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli_main()
                self.assertEqual(ctx.exception.code, 2)

        with (
            patch("rustle_sync.client.Client") as mock_v6_cls,
            patch("sys.argv", [
                "rustle_sync", "cli", "--peer", "[2001:db8::1]:36481",
                "--key-file", str(key_file), "list",
            ]),
        ):
            mock_v6_cls.return_value.list_files.return_value = []
            cli_main()
        mock_v6_cls.assert_called_once_with(
            "2001:db8::1", 36481, READ_KEY, peer_id_file=None, docker_network=None,
        )

        with (
            patch("sys.argv", [
                "rustle_sync", "cli", "--peer", "192.0.2.10",
                "--key-file", str(key_file), "list",
            ]),
            redirect_stderr(StringIO()),
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli_main()
            self.assertEqual(ctx.exception.code, 1)

        with patch("rustle_sync.daemon.serve_main") as mock_serve, patch("sys.argv", ["rustle_sync", "serve"]):
            cli_main()
        mock_serve.assert_called_once()

        with patch("rustle_sync.hub.hub_main") as mock_hub, patch("sys.argv", ["rustle_sync", "hub"]):
            cli_main()
        mock_hub.assert_called_once()


class ChecksumTests(unittest.TestCase):
    def test_documented_vector(self):
        self.assertEqual(codec.rolling_checksum(b"wire\n"), bytes.fromhex("07f2025c"))

    def test_bytes_and_bytearray_agree(self):
        samples = (b"", b"\xff", bytes(range(256)) * 257, bytes(32768))
        for data in samples:
            with self.subTest(size=len(data)):
                self.assertEqual(codec.rolling_checksum(data), codec.rolling_checksum(bytearray(data)))


class PieceCacheTests(unittest.TestCase):
    def test_cache_metadata_persists_only_after_verification(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            share = root / "share"
            share.mkdir()
            store = Store(root / "state")
            stack.callback(store.close)
            config = FolderConfig("1", READ_KEY.decode(), "fixture", str(share))
            store.put_folder(config)
            folder = Folder(config, store, PEER)
            payload = b"x" * PIECE_SIZE + b"tail"
            entry, _ = signed_file(payload)
            info = metadata(payload)
            validate_metadata(entry[b"main"], info)
            mandatory = {k: v for k, v in info.items() if k != b"rp"}
            validate_metadata(entry[b"main"], mandatory)
            # Restrict the schema in this unit only, without constructing hostile metadata.
            with patch("rustle_sync.pieces._PLAIN_INFO_FIELDS", frozenset(mandatory)):
                with self.assertRaisesRegex(ValueError, "Unexpected plain piece metadata fields"):
                    validate_metadata(entry[b"main"], info)

            cache = folder.open_piece_cache(config, entry, info)
            self.assertEqual(list(store.partial_files(config.id)), [])
            self.assertEqual(cache.claim({0}), 0)
            with patch.object(cache, "check_source", side_effect=SourceMetadataMismatch):
                with self.assertRaises(SourceMetadataMismatch):
                    folder.open_piece_cache(config, entry, info)
                cache.release(0)
                replacement = folder.open_piece_cache(config, entry, info)
            self.assertIsNot(cache, replacement)
            self.assertIsNone(cache.claim({0}))
            self.assertEqual(list(store.partial_files(config.id)), [])

            self.assertTrue(replacement.save(0, payload[:PIECE_SIZE]))
            self.assertEqual(list(store.partial_files(config.id)), [(entry, info, None)])
            with patch.object(replacement, "check_source", side_effect=SourceMetadataMismatch):
                with self.assertRaises(SourceMetadataMismatch):
                    folder.open_piece_cache(config, entry, info)
            self.assertEqual(replacement.available(), {0})

    def test_legacy_piece_files_are_ignored_and_staged_generations_stay_separate(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            share = root / "share"
            share.mkdir()
            store = Store(root / "state")
            stack.callback(store.close)
            config = FolderConfig("1", READ_KEY.decode(), "fixture", str(share))
            store.put_folder(config)
            folder = Folder(config, store, PEER)
            data = b"x" * PIECE_SIZE + b"end"
            entry, _ = signed_file(data)
            info = metadata(data)
            legacy = store.directory / "pieces" / config.id / entry[b"main"][b"hash"].hex()
            legacy.mkdir(parents=True)
            (legacy / "0").write_bytes(data[:PIECE_SIZE])
            (legacy / "1").write_bytes(b"bad")
            (legacy / "1.partial").write_bytes(b"e")
            cached = folder.open_piece_cache(config, entry, info)
            self.assertEqual(cached.available(), set())
            expected = codec.sha(NAME + b"\0").hex().upper() + ".!sync"
            self.assertEqual(cached.directory, share / ".sync" / expected)
            self.assertEqual((legacy / "0").read_bytes(), data[:PIECE_SIZE])
            self.assertEqual(cached.prefix(1), b"")
            self.assertTrue(cached.save(1, b"end"))
            self.assertEqual(cached.directory.read_bytes(), b"\0" * PIECE_SIZE + b"end")

            # This has a distinct signed version even though its content hash is identical.
            main = {**entry[b"main"], b"time": 101, b"otime": 5}
            next_entry = {b"main": main, b"sig": SIGNING.sign(codec.sha(codec.encode(main)))}
            next_cache = folder.open_piece_cache(config, next_entry, info)
            self.assertEqual(cached.directory, next_cache.directory)
            self.assertFalse(next_cache.directory.exists())
            self.assertFalse(cached.save(0, data[:PIECE_SIZE]))
            self.assertEqual(next_cache.available(), set())
            self.assertFalse(folder.remote_wins(entry))
            self.assertEqual(folder.tree().entries[(NAME,)][b"sig"], next_entry[b"sig"])

    def test_share_cache_restarts_prefix_and_rejects_linked_staging(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            work = Path(directory)
            share = work / "share"
            share.mkdir()
            store = Store(work / "state")
            stack.callback(store.close)
            config = FolderConfig("1", READ_KEY.decode(), "fixture", str(share))
            store.put_folder(config)
            data = b"x" * PIECE_SIZE + b"end"
            entry, _ = signed_file(data)
            info = metadata(data)
            folder = Folder(config, store, PEER)
            cached = folder.open_piece_cache(config, entry, info)
            cached.save_prefix(1, b"e")
            self.assertEqual(list(store.partial_files(config.id)), [])
            self.assertTrue(cached.save(0, data[:PIECE_SIZE]))

            folder = Folder(config, store, PEER)
            cached = folder.partials[(NAME,)]
            self.assertEqual(cached.available(), {0})
            self.assertEqual(cached.verified(0), data[:PIECE_SIZE])
            self.assertEqual(cached.prefix(1), b"e")

            path = cached.directory
            outside = work / "unrelated"
            outside.write_bytes(b"unrelated")
            path.unlink()
            os.link(outside, path)
            with self.assertRaises(OSError):
                cached.save_prefix(1, b"en")
            path.unlink()
            path.symlink_to(outside)
            with self.assertRaises(OSError):
                cached.save_prefix(1, b"en")
            cached.discard()
            self.assertEqual(outside.read_bytes(), b"unrelated")



class LanAndMultiSourceTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.folder = Path(stack.enter_context(TemporaryDirectory()))
        stack.enter_context(redirect_stdout(StringIO()))

    def test_lan_ping_roundtrip_and_interface_filtering(self):
        share_a = codec.sha(b"share-a")
        share_b = codec.sha(b"share-b")
        pkt = lan.build_ping(REMOTE_PEER, 36481, [share_a, share_b])
        self.assertEqual(lan.parse_ping(pkt, PEER), (REMOTE_PEER, 36481, [share_a, share_b]))
        # Self announcements are ignored
        self.assertIsNone(lan.parse_ping(pkt, REMOTE_PEER))
        # Single-share legacy key is also accepted
        legacy = lan.PREFIX + codec.encode({b"m": b"ping", b"peer": REMOTE_PEER, b"port": 36481, b"share": share_a})
        self.assertEqual(lan.parse_ping(legacy, PEER), (REMOTE_PEER, 36481, [share_a]))
        # 169.254.0.0/16 link-local and loopback are filtered out by default
        self.assertFalse(lan._is_usable_ipv4(socket.inet_aton("169.254.10.20")))
        self.assertFalse(lan._is_usable_ipv4(socket.inet_aton("127.0.0.1")))
        self.assertTrue(lan._is_usable_ipv4(socket.inet_aton("192.168.1.50")))
        self.assertEqual(lan.resolve_bind_interface("127.0.0.1"), socket.inet_aton("127.0.0.1"))
        self.assertEqual(lan.resolve_bind_interface("lo"), socket.inet_aton("127.0.0.1"))

    def test_ipv6_loopback_unicast_fallback_independent_of_multicast_send_result(self):
        import errno

        group, port, index = lan.GROUP6, 3838, 1
        multicast = (group, port, 0, index)
        unicast = ("::1", port)
        payload = b"fixture"
        for failure in (None, OSError(errno.ENETUNREACH, "multicast unavailable")):
            with self.subTest(multicast_error=failure is not None):
                sock = Mock()
                sock.sendto.side_effect = failure
                reported = set()
                with patch.object(socket, "socket") as create:
                    lan._announce_ipv6(sock, group, port, [(index, True, True)], payload, reported)
                sock.sendto.assert_called_once_with(payload, multicast)
                create.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
                sender = create.return_value
                sender.bind.assert_called_once_with(("::1", 0))
                sender.sendto.assert_called_once_with(payload, unicast)
                sender.__exit__.assert_called_once()
                self.assertEqual(reported, {(multicast, failure is None), (unicast, True)})

        # Only explicit loopback gets the unicast path. A non-loopback
        # multicast failure must not redirect an announcement to localhost.
        sock = Mock()
        sock.sendto.side_effect = OSError(errno.ENETUNREACH, "multicast unavailable")
        lan._announce_ipv6(sock, group, port, [(index, False, True)], payload, set())
        sock.sendto.assert_called_once_with(payload, multicast)

    def test_ipv6_loopback_fallback_rotates_the_sender_for_each_announcement(self):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as listener, \
                socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as peer:
            listener.bind(("::1", 0))
            peer.bind(("::1", 0))
            peer.settimeout(2)
            reported = set()
            with patch.object(socket, "socket", wraps=socket.socket) as create:
                for _ in range(2):
                    lan._announce_ipv6(listener, lan.GROUP6, peer.getsockname()[1],
                                       [(1, True, False)], b"fixture", reported)
                    data, source = peer.recvfrom(16)
                    self.assertEqual(data, b"fixture")
                    self.assertEqual(source[0], "::1")
                    self.assertNotEqual(source[1], listener.getsockname()[1])
                self.assertEqual(create.call_count, 2)

    def test_ipv6_loopback_fallback_remains_available_if_join_fails(self):
        import errno

        def setsockopt(level, option, value):
            if option == socket.IPV6_JOIN_GROUP:
                raise OSError(errno.ENETUNREACH, "join unavailable")

        sock = Mock()
        sock.setsockopt.side_effect = setsockopt
        with patch.object(lan, "interfaces6", return_value=[("::1", 1)]), \
                patch.object(socket, "socket", return_value=sock), patch.object(socket, "has_ipv6", True):
            opened, interfaces = lan._open_ipv6_lan_socket(3838, lan.GROUP6, "lo", True)
        self.assertIs(opened, sock)
        self.assertEqual(interfaces, [(1, True, False)])
        # Exhausting the ephemeral port range must not disable the fallback.
        with patch.object(socket, "socket") as create:
            create.return_value.bind.side_effect = OSError(errno.EADDRINUSE, "busy")
            lan._announce_ipv6(sock, lan.GROUP6, 3838, interfaces, b"fixture", set())
        create.return_value.__exit__.assert_called_once()
        sock.sendto.assert_called_once_with(b"fixture", ("::1", 3838))
        sock.close.assert_not_called()

    def test_piece_cache_claim_release_and_bad_peer_exclusion(self):
        data = b"A" * PIECE_SIZE + b"B" * PIECE_SIZE + b"tail"
        entry, _ = signed_file(data)
        info = metadata(data)
        cache = PieceCache(self.folder / "cache", entry, info)
        p1 = cache.claim(range(3), peer_id=PEER)
        p2 = cache.claim(range(3), peer_id=REMOTE_PEER)
        self.assertEqual((p1, p2), (0, 1))
        # Mark piece 0 as bad from PEER; PEER skips it, REMOTE_PEER can claim it
        cache.release(0, bad_peer=PEER)
        self.assertEqual(cache.bad_pieces(PEER), frozenset({0}))
        self.assertEqual(cache.claim(range(3), peer_id=PEER), 2)
        self.assertEqual(cache.claim(range(3), peer_id=REMOTE_PEER), 0)
        cache.release(1)
        cache.release(2)
        cache.release(0)

    def test_bad_piece_keeps_substream_open_and_fails_over_to_healthy_peer(self):
        data = bytes(range(256)) * 512 + b"tail-bytes"  # 4 pieces + tail = 5 pieces
        entry, _ = signed_file(data, name=b"multi.bin")
        info = metadata(data)
        corrupted = bytearray(data)
        corrupted[PIECE_SIZE + 10] ^= 0xFF  # Corrupt piece 1 only

        bad_pieces_received = []
        client_a, server_a, close_a = make_tunnel_pair()
        self.addCleanup(close_a)
        errors = []

        def run_faulty_server():
            try:
                from rustle_sync.publish import V2, V2Upload
                op, ch, _ = server_a.read_frame()
                self.assertEqual(op, 1)
                server_a.mux(2, ch)
                buf = bytearray()
                while len(buf) < len(V2) + 4:
                    buf.extend(server_a.receive(ch, 3))
                end = len(V2) + 4 + codec.uint(buf[len(V2):len(V2) + 4])
                while len(buf) < end:
                    buf.extend(server_a.receive(ch, 3))
                login = codec.decode(bytes(buf[len(V2) + 4:end]))
                del buf[:end]
                upload = V2Upload(server_a, ch, login, bytes(corrupted), info)
                while True:
                    try:
                        while len(buf) < 4 or len(buf) < 4 + codec.uint(buf[:4]):
                            buf.extend(server_a.receive(ch, 3))
                    except EOFError:
                        return
                    rec_end = 4 + codec.uint(buf[:4])
                    pkt = bytes(buf[4:rec_end])
                    del buf[:rec_end]
                    if pkt.startswith(b"\x15") and len(pkt) == 5:
                        bad_pieces_received.append(codec.uint(pkt[1:5]))
                    else:
                        upload.packet(pkt)
            except BaseException as exc:
                errors.append(exc)

        t_a = threading.Thread(target=run_faulty_server, daemon=True)
        t_a.start()

        share_root = self.folder / "shared_cache"
        share_root.mkdir()
        cache = PieceCache(share_root, entry, info)
        out_dir = self.folder / "out"
        # First peer corrupts piece 1, but still supplies pieces 0, 2, 3, 4 on the same substream!
        result_a = download_v2(
            client_a, entry, out_dir, self.folder / "unused",
            open_cache=lambda _: cache, install=False, peer_id=REMOTE_PEER, fail_on_bad_piece=False,
        )
        t_a.join(timeout=10)
        self.assertFalse(errors, f"Faulty server error: {errors}")
        self.assertIsNone(result_a)
        self.assertEqual(bad_pieces_received, [1])
        self.assertEqual(cache.available(), frozenset({0, 2, 3, 4}))
        self.assertEqual(cache.bad_pieces(REMOTE_PEER), frozenset({1}))

        # Second healthy peer supplies ONLY missing piece 1 and completes the file
        client_b, server_b, close_b = make_tunnel_pair()
        self.addCleanup(close_b)
        client_b.remote_peer = bytes(range(40, 60))
        t_b = threading.Thread(
            target=lambda: serve_file(server_b, b"multi.bin", entry, data, info), daemon=True,
        )
        t_b.start()
        out_path, _ = download_v2(
            client_b, entry, out_dir, self.folder / "unused",
            open_cache=lambda _: cache, install=True, peer_id=client_b.remote_peer, fail_on_bad_piece=False,
        )
        t_b.join(timeout=10)
        self.assertEqual(out_path.read_bytes(), data)

    def test_reader_identity_without_pk_requires_verified_local_public_key(self):
        pk = PUBLIC.public_bytes_raw()
        tunnel = Mock(peer=PEER, remote_peer=REMOTE_PEER, share=bytes(20))
        identity = {b"m": b"id", b"peer": REMOTE_PEER, b"share": tunnel.share}
        session = Mock(tunnel=tunnel, advanced=None)
        session.folder.key = StandardKey(READ_KEY)
        session.folder.public = pk
        PeerSession.state(session, b"stat", Mock(), identity, 0)
        session.folder.remember_public.assert_not_called()
        tunnel.message.assert_called_once_with(b"stat", session.peer_record.return_value)
        for field in (b"peer", b"share"):
            with self.assertRaisesRegex(ValueError, "authenticated tunnel"):
                PeerSession.state(session, b"stat", Mock(), {**identity, field: b"wrong"}, 0)
        for unknown in (None, bytes(32)):
            session.folder.public = unknown
            with self.assertRaisesRegex(ValueError, "verified share public key"):
                PeerSession.state(session, b"stat", Mock(), identity, 0)
        tunnel.message.assert_called_once()

    def test_open_state_checks_local_public_key_when_peer_omits_pk(self):
        pk = PUBLIC.public_bytes_raw()
        tunnel = Mock(peer=PEER, remote_peer=REMOTE_PEER, share=bytes(20))
        identity = {b"m": b"id", b"peer": REMOTE_PEER, b"share": tunnel.share}
        for unknown in (None, bytes(32)):
            tunnel.expect.side_effect = [identity]
            with self.assertRaisesRegex(ValueError, "authorized share"):
                open_state(tunnel, pk, codec.sha(pk), share_public=unknown)
        tunnel.expect.side_effect = [identity, {b"m": b"root", b"hash": bytes(20)}]
        _, verifier, _ = open_state(tunnel, pk, codec.sha(pk), share_public=pk)
        self.assertEqual(verifier.public_bytes_raw(), pk)

    def test_open_state_rejects_excessive_clock_skew(self):
        tunnel = Mock(peer=PEER, remote_peer=REMOTE_PEER, share=bytes(20))
        tunnel.open.return_value = b"stat"
        pk = PUBLIC.public_bytes_raw()
        password = codec.sha(pk)
        now = 1700000000
        tunnel.expect.side_effect = [
            {b"m": b"id", b"peer": REMOTE_PEER, b"share": bytes(20), b"pk": pk},
            {b"m": b"root", b"hash": bytes(20), b"time": now - 600, b"your_time": now},
        ]
        with patch("rustle_sync.protocol.time.time", return_value=now):
            with self.assertRaisesRegex(ValueError, "clock skew"):
                open_state(tunnel, pk, password, max_time_diff=60)

    def test_cli_resume_multi_peer_failover(self):
        key_file = self.folder / "share.key"
        key_file.write_bytes(READ_KEY)
        out_dir, cache_dir = self.folder / "out", self.folder / "cache"
        target = out_dir / "demo.bin"
        client = Client(ADDRESS, PORT, READ_KEY, peer_id=PEER)
        with (
            patch("rustle_sync.client.transport", return_value=nullcontext(Mock())) as mock_transport,
            patch("rustle_sync.client.resume", side_effect=[None, target]) as mock_resume,
        ):
            result = client.resume("demo.bin", out_dir, cache_dir, extra_peers=[("192.0.2.11", 36482)])
        self.assertEqual(result, target)
        self.assertEqual(mock_transport.call_count, 2)
        self.assertEqual(mock_resume.call_args_list[0].args[1:3], (IPv4Address("192.0.2.10"), 36481))
        self.assertEqual(mock_resume.call_args_list[1].args[1:3], (IPv4Address("192.0.2.11"), 36482))

        with (
            patch("rustle_sync.client.Client") as mock_cls,
            patch("sys.argv", [
                "rustle_sync", "cli", "--peer", f"{ADDRESS}:{PORT}", "--key-file", str(key_file),
                "resume", "nested/demo.bin", str(out_dir), str(cache_dir),
                "--fallback-peer", "192.0.2.11:36482", "--fallback-peer", "[2001:db8::12]:36483",
            ]),
        ):
            cli_main()
        mock_cls.return_value.resume.assert_called_once_with(
            "nested/demo.bin", out_dir, cache_dir,
            extra_peers=[("192.0.2.11", 36482), ("2001:db8::12", 36483)],
        )

    def test_cli_resume_multi_peer_reconnects_once_on_eof(self):
        out_dir, cache_dir = self.folder / "out", self.folder / "cache"
        target = out_dir / "demo.bin"
        client = Client(ADDRESS, PORT, READ_KEY, peer_id=PEER)
        with (
            patch("rustle_sync.client.transport", return_value=nullcontext(Mock())) as mock_transport,
            patch("rustle_sync.client.time.sleep") as mock_sleep,
            patch(
                "rustle_sync.client.resume",
                side_effect=[EOFError("cap"), EOFError("cap"), EOFError("stream closed"), target],
            ) as mock_resume,
        ):
            result = client.resume("demo.bin", out_dir, cache_dir, extra_peers=[("192.0.2.11", 36482)])
        self.assertEqual(result, target)
        self.assertEqual(mock_transport.call_count, 4)
        self.assertEqual(mock_sleep.call_count, 2)
        self.assertEqual(
            [call.args[1:3] for call in mock_resume.call_args_list],
            [
                (IPv4Address("192.0.2.10"), 36481),
                (IPv4Address("192.0.2.10"), 36481),
                (IPv4Address("192.0.2.11"), 36482),
                (IPv4Address("192.0.2.11"), 36482),
            ],
        )

    def test_local_version_cycles_write_times_for_same_owner_edits(self):
        target = self.folder / "status.dat"
        target.write_bytes(b"status=0")
        store = Store(self.folder / "store")
        try:
            config = FolderConfig("f1", WRITE_KEY.decode("ascii"), "test", str(self.folder))
            folder = Folder(config, store, PEER)
            status = target.stat()
            first = folder.local_version((b"status.dat",), status, None, kind="file")
            self.assertEqual(first[b"write_times"], 1)

            def prev(main):
                return type("Rec", (), {"entry": {b"main": main}})()

            second = folder.local_version((b"status.dat",), status, prev(first), kind="file")
            self.assertEqual(second[b"write_times"], 2)
            third = folder.local_version((b"status.dat",), status, prev(second), kind="file")
            self.assertEqual(third[b"write_times"], 3)
            fourth = folder.local_version((b"status.dat",), status, prev(third), kind="file")
            self.assertEqual(fourth[b"write_times"], 1)

            other = {**second, b"owner": REMOTE_PEER}
            reset = folder.local_version((b"status.dat",), status, prev(other), kind="file")
            self.assertEqual(reset[b"write_times"], 1)
        finally:
            store.close()

