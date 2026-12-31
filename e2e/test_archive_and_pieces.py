# SPDX-License-Identifier: MPL-2.0

"""Check the shared persisted contract without handing off a volume."""

from contextlib import closing, contextmanager, suppress
import errno
from hashlib import sha1, shake_256
import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import sqlite3
from tempfile import TemporaryDirectory
from threading import Lock, Thread

from disk_contract import data, decode, verify_schema
from http_helpers import raw_request

from client_adapters import LOOPBACK
from compat import allocate_ports
from sync_scenarios import wait_for, write
from fixtures import DaemonTestCase
from profiles import requires_version

PAST = (b"first archived payload" * 900, b"second archived payload" * 900)
PAYLOAD = shake_256(b"state files contract").digest(4 * 1024 * 1024)
OLD_NAME = b"history.bin"
PARTIAL_NAME = b"incomplete.bin"


def require(satisfied, explanation):
    if not satisfied:
        raise AssertionError(explanation)


def basename_bytes(value):
    return [os.fsdecode(part) for part in value.split(b"/")]


def verify_archives(db, directory, fid):
    rows = db.execute(
        "SELECT root, path, stored, hash, archived_at, mode, reason, stamp "
        "FROM archives WHERE folder=? ORDER BY archived_at",
        (fid,),
    ).fetchall()
    require(len(rows) == 2, f"expected two archive records, got {len(rows)}")
    for row, expected in zip(rows, PAST):
        root, path, stored, digest, archived_at, mode, reason, stamp = row
        require(root == os.fsencode(directory) and path == OLD_NAME, "archive points at the wrong file")
        parts = basename_bytes(stored)
        require(all(part not in ("", ".", "..") for part in parts), "unsafe archive-relative path")
        disk = directory.joinpath(".sync", "Archive", *parts)
        require(disk.is_file() and not disk.is_symlink(), "archive payload is missing")
        require(disk.read_bytes() == expected, "archive payload does not match the original bytes")
        # Both test payloads are shorter than the 32 KiB minimum piece size.
        require(digest == sha1(sha1(expected).digest()).digest(), "archive digest mismatch")
        meta = disk.stat()
        require(decode(stamp) == [meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns],
                "archive fingerprint does not describe the stored payload")
        require(archived_at >= 10**18 and 0 <= mode <= 0o777, "archive timestamp or mode is not canonical")
        require(reason in ("replace", "delete"), f"unexpected archive reason: {reason}")


def verify_pieces(db, share_root, fid):
    [(path, raw, metadata)] = db.execute(
        "SELECT path,entry,info FROM partial_files WHERE folder=?", (fid,)
    ).fetchall()
    entry, info = decode(raw), decode(metadata)
    require(path == PARTIAL_NAME and entry[b"main"][b"path"] == [PARTIAL_NAME],
            "partial row does not refer to the intended file")
    require(info[b"length"] == len(PAYLOAD), "wrong signed version size")
    length = info[b"piece length"]
    expected_hashes = b"".join(sha1(PAYLOAD[i:i + length]).digest() for i in range(0, len(PAYLOAD), length))
    require(info[b"pieces"] == expected_hashes, "index does not match the expected piece hashes")
    stage = share_root / ".sync" / (sha1(PARTIAL_NAME + b"\0").hexdigest().upper() + ".!sync")
    require(stage.is_file() and not stage.is_symlink(), "missing regular Resilio-style staged file")
    require(not (stage.parent / "Parts").exists(), "legacy per-piece files were created")
    rows = db.execute(
        "SELECT path,signature,piece,length FROM partial_stage_progress WHERE folder=? ORDER BY piece", (fid,)
    ).fetchall()
    verified = []
    expected_count = len(expected_hashes) // 20
    with stage.open("rb") as file:
        for path, signature, index, saved in rows:
            require(path == PARTIAL_NAME and signature == entry[b"sig"], "progress identifies the wrong version")
            require(0 <= index < expected_count, f"invalid piece index: {index}")
            begin = index * length
            want = PAYLOAD[begin:begin + length]
            require(0 < saved <= len(want), f"invalid saved prefix: {saved}")
            file.seek(begin)
            require(file.read(saved) == want[:saved], f"piece {index} bytes do not match its saved version")
            if saved == len(want):
                require(sha1(want).digest() == expected_hashes[index * 20:(index + 1) * 20],
                        f"piece {index} does not match the indexed digest")
                verified.append(begin)
    require(0 < len(verified) < expected_count, "expected a partially populated stage")
    return stage, verified[0]


def verify_state(receiver, fid, identity):
    state = receiver.state
    database = state / "rustle-sync.sqlite3"
    require(database.is_file() and not (state / "state.json").exists(), "expected only the canonical SQLite database")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        require(db.execute("PRAGMA application_id").fetchone() == (0x52534C53,), "incorrect disk contract identifier")
        require(db.execute("PRAGMA user_version").fetchone() == (1,), "incorrect disk contract version")
        verify_schema(db)
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "orphaned SQLite rows")
        [(peer_id,)] = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchall()
        require(json.loads(peer_id).lower() == identity.lower(), "stored peer ID changed")
        [(raw_config,)] = db.execute("SELECT config FROM folders WHERE id=?", (fid,)).fetchall()
        config = json.loads(raw_config)
        require(config["id"] == fid and Path(config["path"]) == receiver.share, "folder registration is not portable")
        [(raw_entry, stamp)] = db.execute(
            "SELECT entry,stamp FROM files WHERE folder=? AND path=?", (fid, OLD_NAME)
        ).fetchall()
        main = decode(raw_entry)[b"main"]
        require(main[b"state"] == 2 and main[b"path"] == [OLD_NAME] and stamp is None,
                "deleted file was not persisted as a tombstone")
        require(not (receiver.share / os.fsdecode(OLD_NAME)).exists(), "deleted file remains on disk")
        require(not (receiver.share / os.fsdecode(PARTIAL_NAME)).exists(), "unfinished payload was published")
        verify_archives(db, receiver.share, fid)
        require(not (state / "pieces").exists(), "live downloads created a volume-local cache")
        damaged, offset = verify_pieces(db, receiver.share, fid)
        # Negative control: corrupt one byte, without changing logical size.
        with damaged.open("r+b", buffering=0) as file:
            file.seek(offset)
            original = file.read(1)
            file.seek(offset)
            file.write(bytes([original[0] ^ 1]))
            try:
                try:
                    verify_pieces(db, receiver.share, fid)
                except AssertionError as error:
                    require("bytes do not match" in str(error), "corruption hit the wrong check")
                else:
                    raise AssertionError("corrupted chunk unexpectedly passed validation")
            finally:
                file.seek(offset)
                file.write(original)


@contextmanager
def limited_sender(peer_port, downstream_budget):
    """Forward real protocol traffic with a shared downstream cap across retries."""
    remaining = downstream_budget
    lock = Lock()

    class Forwarder(BaseRequestHandler):
        def handle(self):
            nonlocal remaining
            with suppress(OSError), socket.create_connection((LOOPBACK, peer_port), timeout=3) as peer:
                outlets = {self.request: peer, peer: self.request}
                while True:
                    ready, _, _ = select(list(outlets), [], [])
                    for incoming in ready:
                        data = incoming.recv(64 * 1024)
                        if not data:
                            return
                        if incoming is peer:
                            with lock:
                                data = data[:remaining]
                                remaining -= len(data)
                                exhausted = remaining == 0
                            if data:
                                self.request.sendall(data)
                            if exhausted:
                                return
                        else:
                            peer.sendall(data)

    with ThreadingTCPServer((LOOPBACK, 0), Forwarder) as server:
        server.daemon_threads = True
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def inspect_backend(command, peer_command):
    with TemporaryDirectory(prefix="rustle-disk-contract-") as directory:
        root = Path(directory)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        source = peer_command.make("source", root / "source", a_peer, a_http)
        receiver = command.make("receiver", root / "receiver", b_peer, b_http)
        # Known hosts point only to this proxy; discovery and relay are off.
        # The random 4 MiB payload cannot cross a 2 MiB downstream budget,
        # regardless of runner speed or when the management poll runs.
        with limited_sender(source.peer_port, len(PAYLOAD) // 2) as proxy_port:
            try:
                source.start(10)
                receiver.start(10)
                identity = receiver.http("GET", "client")["peerid"]
                share = source.add("ab")
                followed = receiver.add("ab", share["read_key"])
                fid = followed["id"]
                receiver.http("POST", f"folders/{fid}/knownhosts",
                              {"host": LOOPBACK, "port": proxy_port})
                path = source.share / os.fsdecode(OLD_NAME)
                target = receiver.share / path.name
                for content in PAST:
                    write(source, path.name, content)
                    wait_for("new archived fixture payload", 20,
                             lambda: target.is_file() and target.read_bytes() == content)
                path.unlink()
                wait_for("delete fixture to reach receiver", 20, lambda: not target.exists())
                write(source, os.fsdecode(PARTIAL_NAME), PAYLOAD)

                def partial_ready():
                    files = receiver.http("GET", f"folders/{fid}/files")["files"]
                    return any(item["path"] == os.fsdecode(PARTIAL_NAME) and 25 <= item["progress"] < 100
                               for item in files)

                wait_for("partially persisted download", 20, partial_ready)
                # No retry can fetch enough bytes to complete this file. Stop the
                # sender first, then inspect the receiver's durable state.
            finally:
                source.stop()
                receiver.stop()
        verify_state(receiver, fid, identity)




class ArchiveAndPieceContractTests(DaemonTestCase):
    @requires_version("v2", feature="archive")
    def test_restore_empty_file_deleted_by_writable_peer(self):
        peer = self.start_node("peer", command=self.peer_command)
        target = self.start_node("target")
        created = peer.add("ab")
        fid = target.add("ab", created["key"])["id"]
        target.connect(fid, peer)
        peer.connect(created["id"], target)
        name = "empty.txt"
        original = peer.share / name
        received = target.share / name

        write(peer, name, b"")
        wait_for("empty file on target", 20,
                 lambda: received.is_file() and received.read_bytes() == b"")
        original.unlink()
        wait_for("peer deletion applied on target", 20, lambda: not received.exists())

        route = f"folders/{fid}/archive"

        def versions():
            return [row for row in target.http("GET", route)["versions"] if row["path"] == name]

        wait_for("archived empty file", 20, versions)
        [item] = versions()
        target.http("POST", f"{route}/{item['id']}/restore", {})
        self.assertEqual(received.read_bytes(), b"")
        wait_for("restored empty file on peer", 20,
                 lambda: original.is_file() and original.read_bytes() == b"")

    @requires_version("v3", feature="archive")
    def test_archive_restore_refuses_ignored_destination_and_ancestor(self):
        target = self.start_node("target")
        folder = target.http("POST", "folders", {
            "path": str(target.share), "version": 2, "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        route = f"folders/{folder['id']}"
        archive = f"{route}/archive"
        name = "nested/restore.txt"
        payload = b"archive restoration fixture"
        path = target.share / name
        write(target, name, payload)

        def files():
            return {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}

        wait_for("file indexed before eviction", 20, lambda: name in files())
        target.http("PATCH", f"{route}/files/{files()[name]['id']}", {"download": True})
        target.http("PATCH", f"{route}/files/{files()[name]['id']}", {"download": False})
        self.assertFalse(path.exists())

        def versions():
            return [row for row in target.http("GET", archive)["versions"] if row["path"] == name]

        wait_for("evicted file archived", 20, versions)
        [item] = versions()
        archived = Path(item["archive_path"])
        self.assertEqual(archived.read_bytes(), payload)
        ignore = target.share / ".sync" / "IgnoreList"

        def rescan(rules, stage):
            ignore.write_bytes(rules)
            marker = f"barrier-{stage}.txt"
            write(target, marker, stage.encode())
            target.http("POST", f"{route}/rescan")
            wait_for("ignore rules rescanned", 20, lambda: marker in files())

        for rule, stage in ((b"nested/restore.txt\n", "file"), (b"nested\n", "ancestor")):
            with self.subTest(stage=stage):
                rescan(rule, stage)
                if stage == "ancestor":
                    path.parent.rmdir()
                for replace in (False, True):
                    status, _, body = raw_request(
                        target.http_port, "POST", f"/api/v2/{archive}/{item['id']}/restore",
                        headers={"Content-Type": "application/json"},
                        body=json.dumps({"replace": replace}))
                    self.assertEqual(status, 409)
                    self.assertEqual(json.loads(body), {
                        "status": 409, "error": "The destination is excluded from synchronization"})
                    self.assertFalse(path.exists())
                    if stage == "ancestor":
                        self.assertFalse(path.parent.exists())
                    self.assertEqual([row["id"] for row in versions()], [item["id"]])
                    self.assertEqual(archived.read_bytes(), payload)

        rescan(b"", "allowed")
        target.http("POST", f"{archive}/{item['id']}/restore", {})
        self.assertEqual(path.read_bytes(), payload)
        self.assertEqual(archived.read_bytes(), payload)

    @requires_version("v2", feature="archive")
    def test_preexisting_archive_is_discovered_and_restored(self):
        target = self.start_node("legacy-archive-target", sync_trash_ttl=0)
        peer = self.start_node("legacy-archive-peer", command=self.peer_command)
        legacy = target.share / ".sync" / "Archive" / "nested"
        legacy.mkdir(parents=True)
        source = legacy / "old.txt"
        source.write_bytes(b"legacy before registration")
        os.utime(source, (1, 1))
        older = legacy / "1000000000000000000-old.txt"
        older.write_bytes(b"older legacy version")
        outside = target.root / "outside.txt"
        outside.write_bytes(b"not an archive")
        (legacy / "link.txt").symlink_to(outside)
        created = target.add("ab")
        fid = created["id"]
        route = f"folders/{fid}/archive"

        def versions():
            return target.http("GET", route)["versions"]

        entries = versions()
        self.assertEqual(len(entries), 2)
        self.assertEqual({row["path"] for row in entries}, {"nested/old.txt"})
        self.assertEqual({row["reason"] for row in entries}, {"legacy"})
        ids = {Path(row["archive_path"]).name: row["id"] for row in entries}
        self.assertEqual(set(ids), {source.name, older.name})
        self.assertEqual({row["id"] for row in versions()}, set(ids.values()))
        target.stop()
        rows = data(target, "SELECT id, path, stored, reason, stamp FROM archives WHERE folder=?",
                    (fid,))
        self.assertEqual(len(rows), 2)
        marker = f"archive-index:{fid}:{os.fsencode(target.share).hex()}"
        [(value,)] = data(target, "SELECT value FROM settings WHERE name=?", (marker,))
        self.assertIs(json.loads(value), True)
        for ident, path, stored, reason, stamp in rows:
            self.assertEqual(path, b"nested/old.txt")
            archived = legacy / os.fsdecode(stored.split(b"/")[-1])
            self.assertEqual(ids[archived.name], ident)
            self.assertEqual(reason, "legacy")
            st = archived.stat()
            self.assertEqual(decode(stamp), [st.st_dev, st.st_ino, st.st_size,
                                             st.st_mtime_ns, st.st_ctime_ns])
        target.start(10)
        self.assertEqual({row["id"] for row in versions()}, set(ids.values()))
        joined = peer.add("ab", created["read_key"])
        target.connect(fid, peer)
        peer.connect(joined["id"], target)
        target.http("POST", f"{route}/{ids[source.name]}/restore", {})
        restored = target.share / "nested" / "old.txt"
        self.assertEqual(restored.read_bytes(), b"legacy before registration")
        wait_for("legacy restored file published to peer", 20,
                 lambda: (peer.share / "nested" / "old.txt").is_file()
                 and (peer.share / "nested" / "old.txt").read_bytes() == source.read_bytes())
        self.assertEqual(source.read_bytes(), b"legacy before registration")
        self.assertEqual(older.read_bytes(), b"older legacy version")
        self.assertEqual(outside.read_bytes(), b"not an archive")
        self.assertEqual({row["id"] for row in versions()}, set(ids.values()))

    @requires_version("v2", feature="archive")
    def test_archive_retention_preserves_tombstones_and_legacy_files(self):
        owner = self.start_node("owner", command=self.peer_command)
        reader = self.start_node("reader", sync_trash_ttl=0)
        share = owner.add("ab")
        fid = reader.add("ab", share["read_key"])["id"]
        reader.connect(fid, owner)
        original = owner.share / "expired"
        replica = reader.share / original.name
        # Publish the complete fixture atomically and verify the replica's
        # bytes before deleting. A file's existence alone can also describe
        # an earlier empty/incomplete version; archiving it would not test
        # retention of the intended payload.
        payload = b"managed old copy"
        write(owner, original.name, payload)
        wait_for("complete file before deletion", 20,
                 lambda: replica.is_file() and replica.read_bytes() == payload)
        original.unlink()
        wait_for("remote deletion", 20, lambda: not replica.exists())
        owner.stop()
        reader.stop()

        def tombstone():
            [(entry,)] = data(reader, "SELECT entry FROM files WHERE folder=? AND path=?", (fid, b"expired"))
            signed = decode(entry)
            self.assertEqual(signed[b"main"][b"state"], 2)
            return signed[b"sig"]

        signature = tombstone()
        legacy = reader.share / ".sync" / "Archive" / "legacy.txt"
        legacy.write_bytes(b"pre-upgrade copy")
        os.utime(legacy, (1, 1))
        # Age only the managed archive entry without waiting for a real day.
        with closing(sqlite3.connect(reader.state / "rustle-sync.sqlite3")) as db, db:
            self.assertEqual(db.execute("UPDATE archives SET archived_at=1 WHERE folder=? AND path=?",
                                        (fid, b"expired")).rowcount, 1)
        reader.start(10)
        archive = f"folders/{fid}/archive"
        entries = reader.http("GET", archive)["versions"]
        [item] = [row for row in entries if row["path"] == "expired"]
        [imported] = [row for row in entries if row["path"] == "legacy.txt"]
        self.assertEqual(imported["reason"], "legacy")
        self.assertEqual(Path(imported["archive_path"]).read_bytes(), b"pre-upgrade copy")
        # Age the imported row as well as the managed row. Legacy retention
        # must not depend on the time elapsed since the first archive listing.
        reader.stop()
        with closing(sqlite3.connect(reader.state / "rustle-sync.sqlite3")) as db, db:
            self.assertEqual(db.execute("UPDATE archives SET archived_at=1 WHERE folder=? AND id=?",
                                        (fid, imported["id"])).rowcount, 1)
        reader.start(10)
        self.assertEqual([row["id"] for row in reader.http("GET", archive)["versions"]
                          if row["path"] == "legacy.txt"], [imported["id"]])
        managed = Path(item["archive_path"])
        self.assertEqual(managed.read_bytes(), b"managed old copy")
        status, _, body = raw_request(reader.http_port, "POST", f"/api/v2/{archive}/{item['id']}/restore")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body), {"status": 403, "error": "Restoring requires the read/write key"})
        reader.http("PATCH", "client/settings", {"sync_trash_ttl": 1})
        reader.stop()
        reader.start(10)
        self.assertEqual(reader.http("GET", "client/settings")["sync_trash_ttl"], 1)
        wait_for("expiration of the managed archive", 15, lambda: not managed.exists())
        reader.stop()
        self.assertEqual(data(reader, "SELECT id FROM archives WHERE folder=? AND path=?", (fid, b"expired")), [])
        self.assertEqual(legacy.read_bytes(), b"pre-upgrade copy")
        self.assertEqual(data(reader, "SELECT id,reason FROM archives WHERE folder=? AND path=?",
                              (fid, b"legacy.txt")), [(imported["id"], "legacy")])
        self.assertEqual(tombstone(), signature)
        self.assertFalse(replica.exists())

    @requires_version("v2", feature="recovery")
    def test_archive_tombstone_and_partial_piece_disk_contract(self):
        inspect_backend(self.command, self.peer_command)


class BytePathContractTests(DaemonTestCase):
    @requires_version("v2", feature="metadata")
    def test_raw_byte_tombstone_and_unknown_setting_are_preserved(self):
        node = self.start_node("target")
        identity = node.http("GET", "client")["peerid"]
        fid = node.add("ab")["id"]
        name = b"non-utf8-\xff"
        disk = node.share / os.fsdecode(name)
        db_path = node.state / "rustle-sync.sqlite3"

        def entry(state):
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                row = db.execute("SELECT entry,stamp FROM files WHERE folder=? AND path=?", (fid, name)).fetchone()
            if row is None:
                return None
            main = decode(row[0])[b"main"]
            self.assertEqual(main[b"path"], [name])
            return row if main[b"state"] == state else None

        try:
            disk.write_bytes(b"raw name")
        except OSError as error:
            if error.errno != errno.EILSEQ:
                raise
            # APFS enforces valid UTF-8 filenames; keep exercising binary BLOB storage and tombstones.
            name = "utf8-\u8def\u5f84-\u2713.bin".encode("utf-8")
            disk = node.share / os.fsdecode(name)
            disk.write_bytes(b"raw name")
        wait_for("binary path index", 15, lambda: entry(1))
        disk.unlink()
        wait_for("binary path tombstone", 15, lambda: entry(2))
        saved = entry(2)
        self.assertIsNone(saved[1])
        node.stop()
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("INSERT INTO settings(name,value) VALUES ('future_fixture', '{\"one\":2}')")
        node.start(10)
        node.http("PATCH", "client", {"paused": True})
        self.assertEqual(node.http("GET", "client")["peerid"], identity)
        node.stop()
        self.assertEqual(entry(2), saved)
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT value FROM settings WHERE name='future_fixture'").fetchone(),
                             ('{"one":2}',))
