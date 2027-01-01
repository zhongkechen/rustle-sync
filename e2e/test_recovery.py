# SPDX-License-Identifier: MPL-2.0

"""Recovery from an interrupted transfer and from a ciphertext-only replica."""

from base64 import b32encode
from contextlib import closing, suppress
from dataclasses import dataclass
from hashlib import sha1, sha256, shake_256
from pathlib import Path
from select import select
import socket
import shutil
import sqlite3
from socketserver import BaseRequestHandler, ThreadingTCPServer
from stat import S_ISREG
import subprocess
from client_adapters import cli_invocation, mark_case_failed
from threading import Lock, Thread
import time
from typing import Callable

from client_adapters import LOOPBACK
from disk_contract import data, decode, encode, stopped_data
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import observe_for, progress, wait_for, write


def replica_file_sizes(root):
    """Observe published ciphertext, not private replacement files."""
    sizes = {}
    try:
        for path in root.rglob("*"):
            if path.relative_to(root).parts[0] == ".sync" or path.name.startswith(".rustle-sync-"):
                continue
            info = path.stat(follow_symlinks=False)
            if S_ISREG(info.st_mode):
                sizes[path] = info.st_size
    except FileNotFoundError:
        # A rename between enumeration and stat is not a complete observation.
        return None
    return sizes


def matching_ciphertext(root, expected_sizes):
    sizes = replica_file_sizes(root)
    if sizes is None or sorted(sizes.values()) != expected_sizes:
        return None
    try:
        files = {path: path.read_bytes() for path in sizes}
    except FileNotFoundError:
        return None
    if sorted(map(len, files.values())) != expected_sizes:
        return None
    return files


class DownstreamGate:
    """A TCP-only flow barrier; no wire parsing or synthetic transfer data.

    The cumulative budget is enforced across reconnects. Upstream remains
    readable even when downstream is held, so a session closing before the
    checkpoint cannot be counted as overlapping with a later session.
    """

    def __init__(self, backup_port):
        self.lock = Lock()
        self.limit = None
        self.total = 0
        self.sessions = {}
        self.closed_while_held = False
        gate = self

        class Forwarder(BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                session = object()
                try:
                    with socket.create_connection((LOOPBACK, backup_port), timeout=3) as backup:
                        with gate.lock:
                            gate.sessions[session] = 0
                        while True:
                            with gate.lock:
                                held = gate.limit is not None and gate.total >= gate.limit
                            inputs = [self.request] if held else [self.request, backup]
                            ready, _, _ = select(inputs, [], [], 0.1)
                            if self.request in ready:
                                chunk = self.request.recv(64 * 1024)
                                if not chunk:
                                    return
                                backup.sendall(chunk)
                            if backup in ready:
                                # Bound delivery (not merely the read from
                                # the host) across all live connections.
                                with gate.lock:
                                    budget = 64 * 1024
                                    if gate.limit is not None:
                                        budget = min(budget, gate.limit - gate.total)
                                    if not budget:
                                        continue
                                    chunk = backup.recv(budget)
                                    if not chunk:
                                        return
                                    self.request.sendall(chunk)
                                    gate.total += len(chunk)
                                    gate.sessions[session] += len(chunk)
                except OSError:
                    # Endpoint termination is normal outside a held checkpoint.
                    pass
                finally:
                    with gate.lock:
                        if (gate.limit is not None and gate.total >= gate.limit
                                and gate.sessions.get(session, 0)):
                            gate.closed_while_held = True
                        gate.sessions.pop(session, None)

        self.server = ThreadingTCPServer((LOOPBACK, 0), Forwarder)
        self.server.daemon_threads = True
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_address[1]

    def arm(self, budget):
        with self.lock:
            self.closed_while_held = False
            self.limit = self.total + budget

    def release(self):
        with self.lock:
            self.limit = None

    def snapshot(self):
        with self.lock:
            return self.total, self.limit, list(self.sessions.values()), self.closed_while_held

    def close(self):
        self.release()
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


def count_downstream_from(backup_port, *, release=None):
    """Forward and count bytes; optionally hold both directions before authentication."""
    chunks = []

    class Forwarder(BaseRequestHandler):
        def handle(self):
            with suppress(ConnectionRefusedError), socket.create_connection((LOOPBACK, backup_port), timeout=3) as backup:
                outlets = {self.request: backup, backup: self.request}
                # A daemon stopping may reset a live tunnel rather than send EOF.
                with suppress(ConnectionResetError, BrokenPipeError):
                    while True:
                        ready, _, _ = select(list(outlets), [], [])
                        for source in ready:
                            if release is not None:
                                release.wait()
                            data = source.recv(64 * 1024)
                            if not data:
                                return
                            if source is backup:
                                chunks.append(len(data))
                            outlets[source].sendall(data)

    server = ThreadingTCPServer((LOOPBACK, 0), Forwarder)
    server.daemon_threads = True
    return server, chunks


class ReplacementSafetyTests(DaemonTestCase):
    """An in-flight newer version must not damage the installed predecessor."""

    name = "replace.bin"
    old = b"complete original file\n" * 4096
    replacement = shake_256(b"replacement safety").digest(4 * 1024 * 1024)
    edited = b"independent local edit\n" * 4096

    def prepare_replacement(self, *, writable=False):
        sender = self.start_node("replacement-source", command=self.peer_command)
        receiver = self.start_node("replacement-target")
        owner = sender.add("ab")
        fid = receiver.add("ab", owner["key"] if writable else owner["read_key"])["id"]
        route = f"folders/{fid}"
        receiver.http("PATCH", route + "/prefs", {"deletetotrash": True})
        gate = DownstreamGate(sender.peer_port)
        self.addCleanup(gate.close)
        receiver.http("POST", route + "/knownhosts", {"host": LOOPBACK, "port": gate.port})
        destination = receiver.share / self.name
        write(sender, self.name, self.old)

        def committed_old():
            records = data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?",
                           (fid, self.name.encode()))
            return (destination.is_file() and destination.read_bytes() == self.old
                    and bool(records) and decode(records[0][0])[b"main"][b"size"] == len(self.old))

        wait_for("complete original version installed", 25, committed_old)
        self.assertEqual(receiver.http("GET", route + "/archive")["versions"], [])
        # Bound actual traffic even if the daemon ignores its download limit.
        gate.arm(len(self.replacement) // 2)
        write(sender, self.name, self.replacement)
        checkpoint = None

        def partial():
            nonlocal checkpoint
            self.assertTrue(destination.read_bytes() == self.old, "partial replacement changed the live path")
            checkpoint = self.replacement_checkpoint(receiver, fid)
            sent, limit, sessions, disconnected = gate.snapshot()
            self.assertFalse(disconnected, "replacement session ended before the barrier")
            return (sent == limit and bool(sessions) and checkpoint is not None
                    and checkpoint[1] >= len(self.replacement) // 4)

        wait_for("verified replacement pieces while the original remains intact", 20, partial)
        self.assertLessEqual(checkpoint[1], len(self.replacement) // 2)
        return sender, receiver, fid, destination, gate, checkpoint

    def replacement_checkpoint(self, receiver, fid, *, stopped=False):
        query = stopped_data if stopped else data
        args = (fid, self.name.encode())
        rows = query(receiver, "SELECT entry,info FROM partial_files WHERE folder=? AND path=?", args)
        if not rows:
            return None
        entry, info = map(decode, rows[0])
        self.assertEqual(info[b"length"], len(self.replacement))
        length = info[b"piece length"]
        self.assertGreater(len(self.replacement), length)
        rows = query(receiver, "SELECT piece,length FROM partial_stage_progress "
                     "WHERE folder=? AND path=? AND signature=?", (*args, entry[b"sig"]))
        complete = sum(count for i, count in rows
                       if 0 <= i * length < len(self.replacement)
                       and count == min(length, len(self.replacement) - i * length))
        return entry, complete

    def check_replacement(self, receiver, fid, destination, signature):
        route = f"folders/{fid}"

        def complete():
            if destination.read_bytes() != self.replacement:
                return False
            rows = data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?", (fid, self.name.encode()))
            if not rows or decode(rows[0][0])[b"main"][b"size"] != len(self.replacement):
                return False
            self.assertEqual(decode(rows[0][0])[b"sig"], signature)
            versions = [v for v in receiver.http("GET", route + "/archive")["versions"] if v["path"] == self.name]
            return len(versions) == 1 and Path(versions[0]["archive_path"]).read_bytes() == self.old

        wait_for("complete replacement and recoverable original archive", 25, complete)

    @requires_version("v2", feature="recovery")
    def test_replacement_preserves_original_until_full_install(self):
        sender, receiver, fid, destination, gate, checkpoint = self.prepare_replacement()
        gate.release()
        self.check_replacement(receiver, fid, destination, checkpoint[0][b"sig"])

    @requires_version("v2", feature="recovery")
    def test_interrupted_replacement_preserves_original_and_archives_after_resume(self):
        sender, receiver, fid, destination, gate, checkpoint = self.prepare_replacement()
        # Abruptly stop only the receiving process with a verified partial replacement.
        receiver.process.kill()
        receiver.process.wait(timeout=8)
        self.assertNotEqual(receiver.process.returncode, 0)
        self.assertTrue(destination.read_bytes() == self.old, "original bytes changed")
        sender.stop()
        retained = self.replacement_checkpoint(receiver, fid, stopped=True)
        self.assertIsNotNone(retained)
        self.assertEqual(retained[0][b"sig"], checkpoint[0][b"sig"])
        self.assertGreaterEqual(retained[1], checkpoint[1])
        self.assertLess(retained[1], len(self.replacement))
        receiver.start(10)

        def still_original():
            self.assertTrue(destination.read_bytes() == self.old, "original bytes changed")
            self.assertEqual(self.replacement_checkpoint(receiver, fid)[1], retained[1])
            self.assertEqual(receiver.http("GET", f"folders/{fid}/archive")["versions"], [])
        receiver.http("POST", f"folders/{fid}/rescan")
        observe_for("retained original while source remains offline", 0.5, still_original)
        before = gate.snapshot()[0]
        gate.release()
        sender.start(10)
        self.check_replacement(receiver, fid, destination, checkpoint[0][b"sig"])
        # The restarted target must use the previously verified pieces.
        transferred = gate.snapshot()[0] - before
        self.assertGreater(transferred, 0)
        self.assertLessEqual(transferred, len(self.replacement) - retained[1] + 512 * 1024)
        sender.stop()
        receiver.stop()
        self.assertEqual(stopped_data(receiver, "SELECT path FROM partial_files WHERE folder=?", (fid,)), [])
        receiver.start(10)
        self.check_replacement(receiver, fid, destination, checkpoint[0][b"sig"])

    @requires_version("v2", feature="recovery")
    def test_concurrent_local_edit_survives_held_replacement(self):
        sender, receiver, fid, destination, gate, checkpoint = self.prepare_replacement(writable=True)
        # The same TCP connection is still open while its downstream is held.
        self.assertTrue(destination.read_bytes() == self.old, "original bytes changed")
        remote_time = checkpoint[0][b"main"][b"time"]
        wait_for("clock past incoming signed version", 5, lambda: int(time.time()) > remote_time)
        write(receiver, self.name, self.edited)
        route = f"folders/{fid}"

        def local_version():
            self.assertTrue(destination.read_bytes() == self.edited, "stale installation overwrote the local edit")
            rows = data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?", (fid, self.name.encode()))
            return (bool(rows) and decode(rows[0][0])[b"main"][b"time"] > remote_time
                    and decode(rows[0][0])[b"main"][b"size"] == len(self.edited))

        self.assertTrue(destination.read_bytes() == self.edited, "local edit changed before release")
        self.assertLess(self.replacement_checkpoint(receiver, fid)[1], len(self.replacement))
        sent, limit, sessions, disconnected = gate.snapshot()
        self.assertEqual(sent, limit)
        self.assertTrue(sessions)
        self.assertFalse(disconnected)
        gate.release()
        receiver.http("POST", route + "/rescan")
        wait_for("newer local version signed after release", 10, local_version)
        peer_path = sender.share / self.name

        def converged():
            self.assertTrue(destination.read_bytes() == self.edited, "stale installation overwrote the local edit")
            return peer_path.is_file() and peer_path.read_bytes() == self.edited

        wait_for("newer local edit reaches the assisting peer", 25, converged)
        receiver.http("POST", route + "/rescan")
        self.assertTrue(local_version())
        # A stale remote replacement cannot archive or replace the local edit.
        self.assertEqual(receiver.http("GET", route + "/archive")["versions"], [])
        sender.stop()
        receiver.stop()
        receiver.start(10)
        self.assertTrue(local_version())
        self.assertEqual(receiver.http("GET", route + "/archive")["versions"], [])
        # A superseded cache must never become the visible active version.
        # The implementations differ in eager reaping of unused cache rows.
        rows = receiver.http("GET", route + "/files")["files"]
        self.assertEqual([row["progress"] for row in rows if row["path"] == self.name], [100])


class PartialSourcesTests(DaemonTestCase):
    port_pairs = 4

    def prepare_sources(self, publisher_command, *, seed_legacy_control=False):
        publisher = self.start_node("original", command=publisher_command)
        # These disposable fixtures use the target implementation because we seed their caches.
        sources = [self.start_node(name, download_limit=256)
                   for name in ("even", "odd")]
        name = "nested/sparse.bin"
        payload = shake_256(b"complementary pieces").digest(2 * 1024 * 1024)
        share = publisher.add("ab")
        write(publisher, name, payload)
        ids = [source.add("ab", share["read_key"])["id"] for source in sources]

        def percentage(node, fid):
            files = node.http("GET", f"folders/{fid}/files")["files"]
            return next((row["progress"] for row in files if row["path"] == name), 0)

        def cache(node, fid):
            [(entry, info)] = stopped_data(node, "SELECT entry,info FROM partial_files WHERE folder=? AND path=?",
                                           (fid, name.encode()))
            signature = decode(entry)[b"sig"]
            self.assertFalse((node.state / "pieces").exists())
            return node.share / ".sync" / (sha1(b"nested\0sparse.bin\0").hexdigest().upper() + ".!sync"), decode(info), signature

        # Obtain real signed partial rows through the protocol. The complete
        # publisher must be offline before the receiving node ever starts.
        for source, fid in zip(sources, ids):
            source.connect(fid, publisher)
            wait_for(f"{source.role} to start receiving", 20, lambda: 0 < percentage(source, fid) < 100)
            source.stop()
            self.assertFalse((source.share / name).exists())
        publisher.stop()

        # Only adjust disposable, stopped source caches. Leave their signed
        # metadata intact and never write to the receiver's volume.
        even, odd = sources
        first, metadata, signature = cache(even, ids[0])
        second, other, other_signature = cache(odd, ids[1])
        self.assertEqual(signature, other_signature)
        self.assertEqual(first.name, second.name)
        self.assertEqual(metadata, other)
        length = metadata[b"piece length"]
        pieces = [payload[i:i + length] for i in range(0, len(payload), length)]
        self.assertGreaterEqual(len(pieces), 4)
        self.assertEqual(len(pieces) % 2, 0)
        self.assertEqual(metadata[b"pieces"], b"".join(sha1(piece).digest() for piece in pieces))
        for parity, (source, fid, stage) in enumerate(zip(sources, ids, (first, second))):
            self.assertTrue(stage.is_file())
            with stage.open("wb") as file:
                for index in range(parity, len(pieces), 2):
                    file.seek(index * length)
                    file.write(pieces[index])
            with closing(sqlite3.connect(source.state / "rustle-sync.sqlite3")) as db, db:
                db.execute("DELETE FROM partial_stage_progress WHERE folder=? AND path=?",
                           (fid, name.encode()))
                db.executemany("INSERT INTO partial_stage_progress VALUES (?, ?, ?, ?, ?)",
                               [(fid, name.encode(), signature, i, len(pieces[i]))
                                for i in range(parity, len(pieces), 2)])
        if seed_legacy_control:
            # Old storage-local and share-local layouts are not fallback inputs.
            # Only the sequential regression seeds obsolete paths as a
            # negative control; the concurrent sources are strictly disjoint.
            for legacy in (even.state / "pieces" / ids[0] / signature.hex(),
                           even.share / ".sync" / "Parts" / signature.hex()):
                legacy.mkdir(parents=True)
                for i in range(1, len(pieces), 2):
                    (legacy / str(i)).write_bytes(pieces[i])
        return sources, ids, share["read_key"], name, payload, pieces, length, signature, cache, percentage

    @requires_version("v2", feature="recovery")
    def test_complementary_partial_sources_survive_restart_and_fill_only_missing_pieces(self):
        sources, ids, read_key, name, payload, pieces, length, signature, cache, percentage = self.prepare_sources(
            self.peer_command, seed_legacy_control=True)
        even, odd = sources
        even.start(10)
        self.assertEqual(percentage(even, ids[0]), 50)
        self.assertFalse((even.share / name).exists())
        receiver = self.start_node("receiver")
        fid = receiver.add("ab", read_key)["id"]
        destination = receiver.share / name
        receiver.connect(fid, even)
        wait_for("all even pieces", 20, lambda: percentage(receiver, fid) == 50)
        self.assertFalse(destination.exists())
        even.stop()
        receiver.stop()
        saved, _, saved_signature = cache(receiver, fid)
        self.assertEqual(saved.name, sha1(b"nested\0sparse.bin\0").hexdigest().upper() + ".!sync")
        self.assertEqual(saved_signature, signature)
        self.assertFalse((receiver.share / ".sync" / "Parts").exists())
        with saved.open("rb") as staged:
            for i in range(0, len(pieces), 2):
                staged.seek(i * length)
                self.assertEqual(staged.read(length), pieces[i])
                if i + 2 < len(pieces):
                    self.assertEqual(staged.read(length), bytes(length))
        self.assertEqual(saved.stat().st_size, (len(pieces) - 1) * length)
        receiver.start(10)
        self.assertEqual(percentage(receiver, fid), 50)
        self.assertFalse(destination.exists())
        odd.start(10)
        self.assertEqual(percentage(odd, ids[1]), 50)
        receiver.connect(fid, odd)
        wait_for("only the odd source to complete the file", 20,
                 lambda: destination.is_file() and percentage(receiver, fid) == 100)
        self.assertEqual(sha256(destination.read_bytes()).digest(), sha256(payload).digest())
        odd.stop()
        receiver.stop()
        self.assertEqual(stopped_data(receiver, "SELECT path FROM partial_files WHERE folder=?", (fid,)), [])
        [(entry,)] = stopped_data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?", (fid, name.encode()))
        completed = decode(entry)
        self.assertEqual(completed[b"sig"], signature)
        self.assertFalse(saved.exists())
        self.assertEqual(stopped_data(receiver, "SELECT piece FROM partial_stage_progress WHERE folder=?", (fid,)), [])
        self.assertEqual(completed[b"have"], len(pieces))
        receiver.start(10)
        self.assertEqual(percentage(receiver, fid), 100)
        self.assertEqual(sha256(destination.read_bytes()).digest(), sha256(payload).digest())

    @requires_version("v2", feature="recovery", peer_fixture="target-backed complementary partial source caches")
    def test_simultaneous_complementary_partial_sources(self):
        # All disposable nodes are target-backed; only the target's receiver
        # behavior is under test. This is not a mixed-peer transfer.
        sources, ids, read_key, name, payload, pieces, length, signature, cache, percentage = self.prepare_sources(
            self.command)
        gates = []
        for parity, (source, fid) in enumerate(zip(sources, ids)):
            rows = stopped_data(source, "SELECT piece,length FROM partial_stage_progress "
                                "WHERE folder=? AND path=? AND signature=?", (fid, name.encode(), signature))
            self.assertEqual(set(rows), {(i, len(pieces[i])) for i in range(parity, len(pieces), 2)})
            source.start(10)
            self.assertEqual(percentage(source, fid), 50)
            self.assertFalse((source.share / name).exists())
            gate = DownstreamGate(source.peer_port)
            self.addCleanup(gate.close)
            gate.arm(len(payload) // 4)
            gates.append(gate)

        receiver = self.start_node("receiver", max_parallel_peers=2)
        fid = receiver.add("ab", read_key)["id"]
        destination = receiver.share / name
        route = f"folders/{fid}/knownhosts"
        receiver.http("PUT", route, {"hosts": [f"{LOOPBACK}:{gate.port}" for gate in gates]})

        def verified_indices():
            rows = data(receiver, "SELECT piece,length FROM partial_stage_progress "
                        "WHERE folder=? AND path=? AND signature=?", (fid, name.encode(), signature))
            return {i for i, count in rows if 0 <= i < len(pieces) and count == len(pieces[i])}

        def overlap():
            self.assertFalse(destination.exists(), "installed while both sources were bounded")
            for gate in gates:
                sent, limit, sessions, disconnected = gate.snapshot()
                self.assertFalse(disconnected, "source disconnected before the overlap barrier")
                if sent != limit or not sessions or not any(n >= length for n in sessions):
                    return False
            indices = verified_indices()
            return bool(indices & set(range(0, len(pieces), 2))) and bool(indices & set(range(1, len(pieces), 2)))

        # Both streams must contribute verified pieces while neither can send
        # its entire half, and both must still be live. The barrier deadline is
        # shorter than the protocol's 15-second IO timeout; a serial transfer
        # cannot fill the first budget then advance to the second source.
        wait_for("overlapping verified contributions from both bounded sources", 10, overlap)
        indices = verified_indices()
        progress(f"Concurrent recovery: {len(indices)} verified pieces across both source parities; "
                 f"downstream bytes={[gate.snapshot()[0] for gate in gates]}")
        self.assertLess(len(indices), len(pieces))
        self.assertTrue(overlap(), "lost overlap before releasing the held sources")
        for gate in gates:
            gate.release()
        wait_for("complete file from simultaneous complementary sources", 20,
                 lambda: destination.is_file() and percentage(receiver, fid) == 100)
        self.assertEqual(sha256(destination.read_bytes()).digest(), sha256(payload).digest())
        for source, gate in zip(sources, gates):
            self.assertGreater(gate.snapshot()[0], len(payload) // 4)
            self.assertFalse((source.share / name).exists())
            source.stop()
        receiver.stop()
        self.assertEqual(stopped_data(receiver, "SELECT path FROM partial_files WHERE folder=?", (fid,)), [])
        self.assertEqual(stopped_data(receiver, "SELECT piece FROM partial_stage_progress WHERE folder=?", (fid,)), [])
        [(entry,)] = stopped_data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?", (fid, name.encode()))
        self.assertEqual(decode(entry)[b"sig"], signature)
        self.assertEqual(decode(entry)[b"have"], len(pieces))
        stage = receiver.share / ".sync" / (sha1(b"nested\0sparse.bin\0").hexdigest().upper() + ".!sync")
        self.assertFalse(stage.exists())
        receiver.start(10)
        self.assertEqual(percentage(receiver, fid), 100)
        self.assertEqual(sha256(destination.read_bytes()).digest(), sha256(payload).digest())


@dataclass(frozen=True)
class RecoverySources:
    """Endpoint factories only; the receiver and assertions stay in the shared suite."""

    target_command: tuple[str, ...]
    peer_command: tuple[str, ...] | None = None
    peer_primary: bool = False
    start_primary: Callable | None = None
    start_backup: Callable | None = None


def run_recovery(sources):
    case = RecoveryTests("check_interrupted_download")
    case.cli_command = sources.target_command
    case.peer_cli_command = sources.peer_command or sources.target_command
    case.sources = sources
    try:
        case.debug()
    except BaseException:
        mark_case_failed(getattr(case, "nodes", ()))
        raise
    finally:
        # debug() propagates failures before calling registered cleanups.
        case.doCleanups()


class RecoveryTests(DaemonTestCase):
    def start_primary(self, name, payload):
        if self.sources.start_primary is not None:
            return (*self.sources.start_primary(self, name, payload), None)
        command = self.peer_command if self.sources.peer_primary else self.command
        primary = self.start_node("primary", command=command)
        created = primary.add("ab")
        write(primary, name, payload)
        return primary, created["read_key"], primary.stop, created["id"]

    def check_interrupted_download(self):
        if self.sources.start_backup is not None:
            backup = self.sources.start_backup(self)
        else:
            command = self.command if self.sources.peer_primary else self.peer_command
            backup = self.start_node("backup", command=command)
        receiver = self.start_node("receiver", download_limit=2048)
        name = "payload.bin"
        payload = shake_256(b"interrupted sync").digest(16 * 1024 * 1024)
        expected = sha256(payload).digest()
        primary, read_key, stop_primary, primary_id = self.start_primary(name, payload)
        seeded = backup.add("ab", read_key)
        backup.connect(seeded["id"], primary)
        # Seed over the same reciprocal known-address setup as ordinary A/B sync.
        # The receiver is still joined only after the backup has the full file.
        if primary_id is not None:
            primary.connect(primary_id, backup)
        seeded_file = backup.share / name

        def backup_has_file():
            primary.alive()
            backup.alive()
            with suppress(FileNotFoundError):
                return (seeded_file.stat().st_size == len(payload)
                        and sha256(seeded_file.read_bytes()).digest() == expected)
            return False

        wait_for("backup to hold the complete signed version", 25, backup_has_file)

        joined = receiver.add("ab", read_key)
        receiver.connect(joined["id"], primary)
        route = f"folders/{joined['id']}"

        def download_percent():
            files = receiver.http("GET", f"{route}/files")["files"]
            return next((item["progress"] for item in files if item["path"] == name), 0)

        wait_for("receiver to verify at least 40% of the file", 20, lambda: download_percent() >= 40)
        checkpoint = download_percent()
        self.assertGreaterEqual(checkpoint, 40)
        self.assertLess(checkpoint, 100)
        self.assertFalse((receiver.share / name).exists())
        stop_primary()
        receiver.stop()
        receiver.start(10)
        retained = download_percent()
        self.assertGreaterEqual(retained, checkpoint)
        self.assertLess(retained, 100)
        self.assertFalse((receiver.share / name).exists())

        proxy, chunks = count_downstream_from(backup.peer_port)
        with proxy:
            thread = Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                receiver.http("POST", f"{route}/knownhosts", {"host": LOOPBACK, "port": proxy.server_address[1]})
                received = receiver.share / name
                wait_for("receiver to complete the file using the backup", 30,
                         lambda: download_percent() == 100 and received.is_file()
                         and sha256(received.read_bytes()).digest() == expected)
            finally:
                receiver.stop()
                proxy.shutdown()
                thread.join()

        # Progress rounds down to a whole percent. Allow protocol framing and
        # metadata on top of that upper bound for the remaining file data.
        transferred = sum(chunks)
        remaining = len(payload) * (100 - retained) // 100
        progress(f"Recovery evidence: checkpoint={checkpoint}%, retained={retained}%, "
                 f"backup downstream={transferred} bytes, "
                 f"remaining payload upper bound={remaining} bytes")
        self.assertGreater(transferred, 0)
        self.assertLessEqual(transferred, remaining + 512 * 1024)

    @requires_version("v2", feature="encrypted-replicas")
    def test_ciphertext_replica_recovers_online_and_with_offline_decrypt(self):
        source = self.start_node("writer", command=self.peer_command)
        replica = self.start_node("ciphertext")
        payloads = {"private.txt": b"plaintext marker used in the test\n", "nested/empty.txt": b"",
                    "nested/资料.bin": shake_256(b"encrypted replica").digest(2 * 1024 * 1024 + 19)}
        owner = source.control("share_create", path=str(source.share), force=True,
                               encrypted=True, searchlan=False)
        for name, payload in payloads.items():
            write(source, name, payload)
        replica_folder = replica.http("POST", "folders", {"path": str(replica.share),
                                                         "secret": owner["encryptsecret"], "searchlan": False})
        self.assertEqual(replica_folder["secrettype"], "F")
        self.assertFalse(replica_folder["iswritable"])
        replica.connect(replica_folder["id"], source)
        encrypted_sizes = sorted(len(data) for data in payloads.values())

        def replica_files():
            return {path.relative_to(replica.share).as_posix(): path
                    for path in replica.share.rglob("*") if path.is_file()
                    and path.relative_to(replica.share).parts[0] != ".sync"}

        def committed_replica_files():
            rows = data(replica, "SELECT path, entry, stamp FROM files WHERE folder=?",
                        (replica_folder["id"],))
            files = {}
            for path, raw, stamp in rows:
                main = decode(raw)[b"main"]
                if main[b"state"] == 1 and main[b"type"] == 1 and stamp is not None:
                    files[path.decode("ascii")] = main.get(b"size", 0)
            return files

        # A staged file can already have the final length before it has been
        # renamed and its signed record committed. Wait for both, not sizes alone.
        def complete():
            files = committed_replica_files()
            observed = replica_file_sizes(replica.share)
            if observed is None:
                return False
            published = {path.relative_to(replica.share).as_posix(): size
                         for path, size in observed.items()}
            return sorted(files.values()) == encrypted_sizes and published == files

        wait_for("all three ciphertext files committed in the replica", 25, complete)
        # Publish a new file while the ciphertext endpoint is stopped.
        replica.stop()
        delayed = "nested/offline-update.bin"
        payloads[delayed] = shake_256(b"offline replica update").digest(2 * 1024 * 1024 + 29)
        write(source, delayed, payloads[delayed])
        # The replica, not the writer, is under test. The update was written
        # while the replica was offline; require a committed replica copy
        # before removing the writer and verifying recovery from F alone.
        replica.start(10)
        encrypted_sizes = sorted(len(data) for data in payloads.values())
        wait_for("restarted F endpoint to commit the offline update", 25, complete)
        source.stop()

        reader = self.start_node("reader", command=self.peer_command)
        joined = reader.add("def", owner["rosecret"])
        reader.connect(joined["id"], replica)
        for name, payload in payloads.items():
            path = reader.share / name
            wait_for(f"reader to recover {name} using only F", 25,
                     lambda: path.is_file() and path.read_bytes() == payload)
        reader.stop()
        replica.stop()

        def fingerprints(files):
            return {name: (len(payload), sha256(payload).hexdigest())
                    for name, payload in files.items()}

        # Capture the immutable replica before running either offline command.
        # Compare exact filenames as well so staging files cannot be hidden.
        snapshot = {name: path.read_bytes() for name, path in replica_files().items()}
        self.assertEqual(set(snapshot), set(committed_replica_files()))
        for name in payloads:
            self.assertNotIn(name, snapshot.keys())
        plaintext_digest = sha256(payloads["nested/资料.bin"]).hexdigest()
        for name, encrypted in snapshot.items():
            self.assertFalse(payloads["private.txt"] in encrypted, name)
            self.assertNotEqual(sha256(encrypted).hexdigest(), plaintext_digest, name)

        key_file = self.root / "recovery.key"
        key_file.write_text(owner["encryptsecret"])
        key_file.chmod(0o600)
        output = self.root / "recovered"
        command = cli_invocation(self.command, "decrypt", "--key-file", str(key_file),
                   str(replica.state), str(replica.share), str(output))
        progress("Offline decrypt: reject ciphertext-only key (timeout=20s)")
        rejected = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(output.exists())

        key_file.write_text(owner["rosecret"])
        progress("Offline decrypt: restore with read-only key (timeout=20s)")
        restored = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        # A whole-file digest preserves the content check without asking
        # unittest's difflib to format megabytes of binary data on a mismatch.
        recovered = {path.relative_to(output).as_posix(): path.read_bytes()
                     for path in output.rglob("*") if path.is_file()}
        self.assertEqual(fingerprints(recovered), fingerprints(payloads), "restored files")
        self.assertEqual(fingerprints({name: path.read_bytes() for name, path in replica_files().items()}),
                         fingerprints(snapshot), "ciphertext changed during offline recovery")


    @requires_version("rustle", feature="encrypted-replicas")
    def test_portable_f_recovery_retains_immutable_generations(self):
        self._portable_f_recovery(producer_under_test=True)

    @requires_version("rustle", feature="encrypted-replicas")
    def test_portable_f_recovery_reads_peer_generation(self):
        self._portable_f_recovery(producer_under_test=False)

    def _portable_f_recovery(self, *, producer_under_test):
        writer = self.start_node("portable-writer", command=self.peer_command if producer_under_test else self.command)
        replica = self.start_node("portable-replica", command=self.command if producer_under_test else self.peer_command)
        owner = writer.control("share_create", path=str(writer.share), force=True,
                               encrypted=True, searchlan=False)
        old = b"older ciphertext generation" * 8192
        newer = b"newer ciphertext generation" * 16384
        write(writer, "file.bin", old)
        write(writer, "deleted.bin", b"retained in previous generation")
        write(writer, "nested/empty", b"")
        (writer.share / "nested/link").symlink_to("../file.bin")
        replica_folder = replica.add("def", owner["encryptsecret"])
        replica.connect(replica_folder["id"], writer)
        recovery = replica.share / ".sync/Recovery"

        def current(predicate):
            try:
                selector = (recovery / "CURRENT").read_bytes()
                raw = (recovery / selector.strip().decode("ascii") / "index").read_bytes()
            except FileNotFoundError:
                return None
            self.assertEqual(len(selector), 65)
            self.assertEqual(selector, sha256(raw).hexdigest().encode("ascii") + b"\n")
            index = decode(raw)
            self.assertEqual(set(index), {b"format", b"share_id", b"public", b"entries"})
            self.assertEqual(index[b"format"], b"F")
            self.assertEqual(len(index[b"public"]), 32)
            rows = index[b"entries"]
            self.assertEqual([row[b"path"] for row in rows], sorted(row[b"path"] for row in rows))
            if predicate([row[b"entry"][b"main"] for row in rows]):
                return selector, raw, index
            return None

        def sizes(main):
            return sorted(row.get(b"size", 0) for row in main if row[b"state"] == 1 and row[b"type"] == 1)

        first_sizes = sorted([len(old), len(b"retained in previous generation"), 0, 0])
        wait_for("first durable portable generation", 30, lambda: current(lambda rows: sizes(rows) == first_sizes))
        first, first_raw, first_index = current(lambda rows: sizes(rows) == first_sizes)
        write(writer, "file.bin", newer)
        (writer.share / "deleted.bin").unlink()
        second_sizes = sorted([len(newer), 0, 0])
        wait_for("replacement and tombstone in new portable generation", 30, lambda: current(
            lambda rows: sizes(rows) == second_sizes and any(row[b"state"] == 2 for row in rows)))
        second, second_raw, second_index = current(
            lambda rows: sizes(rows) == second_sizes and any(row[b"state"] == 2 for row in rows))
        self.assertNotEqual(first, second)
        writer.stop()
        replica.stop()

        # Copy only the recovery directory to a fresh host. Neither original
        # daemon state nor mutable ciphertext files are available to restoration.
        clean = self.root / "standalone"
        portable = clean / ".sync/Recovery"
        shutil.copytree(recovery, portable)
        self.assertEqual((portable / first.strip().decode("ascii") / "index").read_bytes(), first_raw)
        self.assertEqual((portable / second.strip().decode("ascii") / "index").read_bytes(), second_raw)
        for raw in (first_raw, second_raw):
            self.assertNotIn(b"file.bin", raw)
            self.assertNotIn(owner["rosecret"].encode("ascii"), raw)
            self.assertNotIn(str(replica.share.parent).encode(), raw)
        for index in (first_index, second_index):
            for row in index[b"entries"]:
                self.assertEqual(set(row[b"entry"]), {b"main", b"sig"})
                for length, digest in row[b"blocks"]:
                    block = portable / "blocks" / digest.hex()
                    self.assertEqual(block.stat().st_size, length)
                    self.assertEqual(sha256(block.read_bytes()).digest(), digest)
        incomplete = portable / ("0" * 64)
        incomplete.mkdir()
        (incomplete / "index").write_bytes(b"incomplete")

        def restore(command, key, output):
            # Both CLIs read the key through the filesystem API. A pipe via
            # /dev/stdin keeps it out of argv, logs, and temporary disk files.
            return subprocess.run(cli_invocation(command, "decrypt", "--key-file", "/dev/stdin",
                                  str(portable), str(clean), str(output)), input=key,
                                  cwd=self.root, capture_output=True, text=True, timeout=20)

        def verify_output(output, expected, deleted):
            self.assertEqual(sha256((output / "file.bin").read_bytes()).digest(), sha256(expected).digest())
            self.assertEqual((output / "nested/empty").read_bytes(), b"")
            self.assertEqual((output / "nested/link").readlink(), Path("../file.bin"))
            if deleted:
                self.assertFalse((output / "deleted.bin").exists())
            else:
                self.assertEqual((output / "deleted.bin").read_bytes(), b"retained in previous generation")

        # Both matrix roles exercise the target CLI.
        for name, key in (("E", owner["rosecret"]), ("D", owner["secret"])):
            output = self.root / f"portable-{name}"
            restored = restore(self.command, key, output)
            self.assertEqual(restored.returncode, 0, restored.stderr)
            self.assertIn("completeness or freshness", restored.stdout)
            verify_output(output, newer, True)

        old_output = self.root / "portable-historical"
        (portable / "CURRENT").write_bytes(first)
        restored = restore(self.command, owner["rosecret"], old_output)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        verify_output(old_output, old, False)
        (portable / "CURRENT").write_bytes(second)

        refused = self.root / "portable-refused"
        refused.mkdir()
        def rejects(key=owner["rosecret"]):
            result = restore(self.command, key, refused)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(refused.is_dir())
            self.assertEqual(list(refused.iterdir()), [])
        rejects(owner["encryptsecret"])
        rejects("D" + b32encode(bytes(20)).decode("ascii"))
        digest = next(digest for row in second_index[b"entries"] for _, digest in row[b"blocks"])
        block = portable / "blocks" / digest.hex()
        original = block.read_bytes()
        block.unlink()
        rejects()
        block.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        rejects()
        block.write_bytes(original)

        # Recomputed local index digest is not a substitute for a signature.
        row = second_index[b"entries"][0]
        row[b"entry"][b"sig"] = bytes(64)
        bad = encode(second_index)
        forged = sha256(bad).hexdigest()
        (portable / forged).mkdir()
        (portable / forged / "index").write_bytes(bad)
        (portable / "CURRENT").write_bytes(forged.encode("ascii") + b"\n")
        rejects()
        (portable / "CURRENT").write_bytes(b"../invalid\n")
        rejects()
        (portable / "CURRENT").write_bytes(second)
        restored = restore(self.command, owner["rosecret"], refused)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        verify_output(refused, newer, True)
