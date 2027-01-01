# SPDX-License-Identifier: MPL-2.0

"""Sync, archive and recovery across a normal daemon restart."""

from hashlib import sha1, sha256, shake_256
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from threading import Thread

from compat import allocate_ports
from client_adapters import LOOPBACK
from disk_contract import decode, stopped_data
from sync_scenarios import progress as evidence, wait_for, write
from test_archive_and_pieces import limited_sender
from test_recovery import count_downstream_from


from fixtures import DaemonTestCase
from profiles import requires_version


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def storage_lock_rejected(result):
    """Only a storage-lock diagnostic can establish exclusive state ownership."""
    message = result.stderr.lower()
    return (result.returncode != 0
            and b"address already in use" not in message
            and (b"the storage directory is already in use" in message
                 or b"daemon storage is already in use" in message))


def restart(target_command, peer_command, initial, fmt="ab"):
    with tempfile.TemporaryDirectory(prefix="rustle-state-restart-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http, lock_peer, lock_http = allocate_ports(6)
        node = target_command.make(initial, root / "restart", a_peer, a_http)
        # A second launch uses the same storage, but two independently allocated
        # listener ports. A missing storage lock cannot pass on a bind failure.
        contender = target_command.make("contender", node.root, lock_peer, lock_http)
        follower = peer_command.make("follower", root / "follower", b_peer, b_http)
        try:
            node.start(10)
            follower.start(10)
            identity = node.http("GET", "client")["peerid"]
            owner = node.add(fmt)
            key = owner["id"]
            joined = follower.add(fmt, owner["read_key"])
            follower.connect(joined["id"], node)
            node.connect(owner["id"], follower)
            source = node.share / "restart.txt"
            target = follower.share / source.name
            source.write_bytes(b"before the restart")
            wait_for("initial file", 15,
                     lambda: target.is_file() and target.read_bytes() == b"before the restart")
            node.http("PATCH", "client", {"paused": True})

            require(contender.state == node.state,
                    "the contender must open the same state directory")
            require({contender.peer_port, contender.http_port}.isdisjoint({a_peer, a_http, b_peer, b_http}),
                    "the contender must have fresh listener ports")
            blocked = subprocess.run(
                contender.launch_command(),
                cwd=contender.root, capture_output=True, timeout=8,
            )
            require(storage_lock_rejected(blocked),
                    "the second daemon must reject the occupied state directory, not a listener")
            require(node.http("GET", "client")["peerid"] == identity,
                    "the original daemon must remain usable after the contender was rejected")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    "the original daemon must retain its share after a rejected contender")

            node.stop()

            node.start(10)
            client = node.http("GET", "client")
            require((node.state / "rustle-sync.sqlite3").is_file()
                    and not (node.state / "state.json").exists(),
                    f"{initial}: restart did not use just the Python state database")
            require(client["peerid"] == identity,
                    f"{initial}: first restart allocated a different device ID")
            require(client["paused"], f"{initial}: first restart lost paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: first restart lost the existing share")
            node.http("PATCH", "client", {"paused": False})
            source.unlink()
            wait_for("deletion from replacement daemon", 15, lambda: not target.exists())

            node.stop()

            node.start(10)
            client = node.http("GET", "client")
            require(client["peerid"] == identity and not client["paused"],
                    f"{initial}: return restart lost identity or updated paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: return restart lost the existing share")
            source.write_bytes(b"after returning")
            wait_for("new version after return restart", 15,
                     lambda: target.is_file() and target.read_bytes() == b"after returning")
        finally:
            node.stop()
            follower.stop()


def reconnect_restart(target_command, peer_command, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-reconnect-restart-") as directory:
        root = Path(directory)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        node = target_command.make(initial, root / "restart", a_peer, a_http)
        follower = peer_command.make("follower", root / "follower", b_peer, b_http)
        try:
            node.start(10)
            follower.start(10)
            owner = node.add("ab")
            folder_id = owner["id"]
            route = f"folders/{folder_id}"
            joined = follower.add("ab", owner["read_key"])
            follower.connect(joined["id"], node)
            node.connect(owner["id"], follower)
            source = node.share / "original"
            target = follower.share / source.name
            source.write_bytes(b"keep this file")
            wait_for("original received", 15, lambda: target.is_file() and target.read_bytes() == source.read_bytes())

            def index_record():
                with sqlite3.connect(node.state / "rustle-sync.sqlite3") as db:
                    return db.execute(
                        "SELECT entry, stamp FROM files WHERE folder = ? AND path = ?",
                        (folder_id, b"original"),
                    ).fetchone()

            original, stamp = index_record()
            require(stamp is not None, "original was not indexed as materialized")
            follower.stop()
            node.http("PATCH", route, {"synclevel": 0})
            node.stop()

            node.start(10)
            new_root = node.root / "new-root"
            new_root.mkdir()
            node.http("PATCH", route, {"path": str(new_root), "synclevel": 2})
            require(node.http("GET", route)["path"] == str(new_root), "lost the registered folder ID")
            require(index_record() == (original, None),
                    f"{initial}: reattaching must preserve signed history and clear its old fingerprint")
            follower.start(10)
            (new_root / "new-file").write_bytes(b"the new root is active")
            new_file = follower.share / "new-file"
            wait_for("new root published", 15,
                     lambda: new_file.is_file() and new_file.read_bytes() == b"the new root is active")
            require(index_record()[0] == original,
                    f"{initial}: the live peer exchanged a different signed entry")
            require(source.read_bytes() == target.read_bytes() == b"keep this file",
                    f"{initial}: reattaching deleted the original or its peer copy")

            node.stop()

            node.start(10)
            (new_root / "after-restart").write_bytes(b"the replacement root persists")
            after_restart = follower.share / "after-restart"
            wait_for("round-trip published", 15,
                     lambda: after_restart.is_file() and after_restart.read_bytes() == b"the replacement root persists")
            require(index_record()[0] == original and target.read_bytes() == b"keep this file",
                    f"{initial}: the round trip lost signed history or deleted the peer copy")
        finally:
            node.stop()
            follower.stop()


def receiving_restart(target_command, peer_command, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-receiver-restart-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        publisher = peer_command.make("publisher", root / "publisher", a_peer, a_http)
        receiver = target_command.make(initial, root / "restart", b_peer, b_http)
        try:
            publisher.start(10)
            receiver.start(10)
            identity = receiver.http("GET", "client")["peerid"]
            owner = publisher.add("ab")
            share = receiver.add("ab", owner["read_key"])
            receiver.connect(share["id"], publisher)
            archive = f"folders/{share['id']}/archive"
            source = publisher.share / "receive.bin"
            target = receiver.share / source.name
            first, second = b"version one" * 8192, b"version two" * 8192
            for content, mtime in ((first, 1700000000), (second, 1700000001)):
                # Publish exactly one complete version per iteration. Distinct
                # integral mtimes also ensure equal-size replacements are
                # observable to publishers that index by size and whole seconds.
                write(publisher, source.name, content, mtime=mtime)
                require(source.stat().st_mtime_ns == mtime * 1_000_000_000,
                        "fixture did not publish its intended version mtime")
                wait_for("receive before switching", 20,
                         lambda: target.is_file() and target.read_bytes() == content)
            versions = receiver.http("GET", archive)["versions"]
            require(len(versions) == 1,
                    f"{initial}: expected one initial archive, got {len(versions)}"
                    f" (sizes: {[v['size'] for v in versions]})")
            first_archive = versions[0]["id"]
            require(Path(versions[0]["archive_path"]).read_bytes() == first,
                    f"{initial}: initial archived file has wrong content")
            receiver.stop()

            receiver.start(10)
            require(receiver.http("GET", "client")["peerid"] == identity, "receive identity changed")
            require([v["id"] for v in receiver.http("GET", archive)["versions"]] == [first_archive],
                    f"{initial}: initial archive not visible to the replacement")
            content = b"version three" * 8192
            write(publisher, source.name, content, mtime=1700000002)
            require(source.stat().st_mtime_ns == 1700000002 * 1_000_000_000,
                    "fixture did not publish its intended version mtime")
            wait_for("receive after switching", 20,
                     lambda: target.is_file() and target.read_bytes() == content)
            versions = receiver.http("GET", archive)["versions"]
            archived = {v["id"]: Path(v["archive_path"]).read_bytes() for v in versions}
            ids = set(archived)
            require(len(ids) == 2 and first_archive in ids,
                    f"{initial}: expected two archives including the original, got {len(ids)}"
                    f" (sizes: {[v['size'] for v in versions]})")
            require(archived[first_archive] == first
                    and archived[next(iter(ids - {first_archive}))] == second,
                    f"{initial}: archived file content changed or is missing")
            receiver.stop()

            receiver.start(10)
            require({v["id"] for v in receiver.http("GET", archive)["versions"]} == ids,
                    f"{initial}: replacement archive not visible after switching back")
        finally:
            receiver.stop()
            publisher.stop()


def _resume_stage(receiver, fid, name, payload):
    path = name.encode("ascii")
    [(raw_entry, raw_info)] = stopped_data(
        receiver, "SELECT entry,info FROM partial_files WHERE folder=? AND path=?", (fid, path))
    entry, info = decode(raw_entry), decode(raw_info)
    length = info[b"piece length"]
    pieces = [payload[i:i + length] for i in range(0, len(payload), length)]
    hashes = b"".join(sha1(piece).digest() for piece in pieces)
    require(info[b"length"] == len(payload) and info[b"pieces"] == hashes,
            "persisted metadata differs from the signed version's bytes")
    require(entry[b"main"][b"path"] == [path] and entry[b"main"][b"hash"] == sha1(hashes).digest(),
            "persisted signed manifest differs from the intended path/digest")
    signature = entry[b"sig"]
    stage = receiver.share / ".sync" / (sha1(path + b"\0").hexdigest().upper() + ".!sync")
    require(stage.is_file() and not stage.is_symlink(), "missing regular staged file")
    rows = stopped_data(
        receiver, "SELECT signature,piece,length FROM partial_stage_progress WHERE folder=? AND path=?",
        (fid, path))
    complete = {}
    saved_bytes = 0
    with stage.open("rb") as file:
        for saved_signature, index, saved in rows:
            require(saved_signature == signature and 0 <= index < len(pieces),
                    "persisted progress refers to the wrong signed piece")
            expected = pieces[index]
            require(0 < saved <= len(expected), "invalid persisted piece prefix")
            file.seek(index * length)
            require(file.read(saved) == expected[:saved], "durable piece/prefix bytes differ")
            saved_bytes += saved
            if saved == len(expected):
                complete[index] = expected
    require(2 <= len(complete) < len(pieces), "fixture must retain multiple incomplete-version pieces")
    return stage, signature, length, len(pieces), complete, saved_bytes


def resume_restart(target_command, peer_command, initial, *, damage=False):
    with tempfile.TemporaryDirectory(prefix="rustle-resume-restart-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        sender = peer_command.make("sender", root / "sender", a_peer, a_http)
        receiver = target_command.make(initial, root / "restart", b_peer, b_http)
        try:
            name = "resume.bin"
            # Keep the original 4 MiB clean control. For the damaged
            # variant, 3 MiB also contains many pieces and avoids one
            # full piece being hidden by whole-percent progress rounding.
            payload = shake_256(b"shared-volume resume").digest((3 if damage else 4) * 1024 * 1024)
            expected = sha256(payload).digest()
            sender.start(10)
            receiver.start(10)
            receiver.http("PATCH", "client/settings", {"dlrate": 512})
            owned = sender.add("ab")
            followed = receiver.add("ab", owned["read_key"])
            fid = followed["id"]
            write(sender, name, payload)
            route = f"folders/{fid}"

            def progress():
                files = receiver.http("GET", route + "/files")["files"]
                return next((entry["progress"] for entry in files if entry["path"] == name), 0)

            # Use only an isolated proxy address, not the source's direct
            # address. The cap is shared across retries and cannot deliver the
            # complete random file even on very fast runners.
            with limited_sender(sender.peer_port, len(payload) // 2) as port:
                receiver.http("POST", route + "/knownhosts", {"host": LOOPBACK, "port": port})
                wait_for("partially downloaded file", 20, lambda: progress() >= 30)
                before = progress()
                require(before < 100, "fixture completed before stopping the receiver")
                sender.stop()
                receiver.stop()

            stage, signature, length, count, complete, saved_bytes = _resume_stage(receiver, fid, name, payload)
            target = receiver.share / name
            require(not target.exists(), "incomplete file was installed")
            damaged_bytes = 0
            if damage:
                # Change only one full-length, already verified piece in a
                # stopped disposable target. The signature, metadata and every
                # other saved range remain untouched.
                damaged = next((index for index, piece in complete.items() if len(piece) == length), None)
                require(damaged is not None, "fixture lacks a full-size cached piece")
                piece = complete.pop(damaged)
                damaged_bytes = len(piece)
                with stage.open("r+b", buffering=0) as file:
                    file.seek(damaged * length)
                    file.write(bytes([piece[0] ^ 1]))
                    file.seek(damaged * length)
                    require(file.read(length) == bytes([piece[0] ^ 1]) + piece[1:],
                            "fixture must damage exactly one byte of the verified piece")

            receiver.start(10)
            after = progress()
            expected_progress = len(complete) * 100 // count
            require(after == expected_progress < 100,
                    f"{initial}: restart must count exactly the good durable pieces "
                    f"({expected_progress}%, got {after}%)")
            require(not target.exists(), "invalid partial file was installed while source was offline")
            if not damage:
                require(before <= after, f"{initial}: lost verified pieces ({before}% to {after}%)")
            receiver.stop()
            with stage.open("rb") as staged:
                for index, piece in complete.items():
                    staged.seek(index * length)
                    require(staged.read(len(piece)) == piece, "restart changed a good cached piece")
            receiver.start(10)
            require(progress() == after and not target.exists(), "offline restart changed verified progress")
            receiver.http("PATCH", "client/settings", {"dlrate": 0})

            # Only this counted route can reach the newly started original
            # sender. The previous proxy is stopped. Count all downstream
            # bytes across attempts, including protocol overhead.
            proxy, chunks = count_downstream_from(sender.peer_port)
            with proxy:
                thread = Thread(target=proxy.serve_forever, daemon=True)
                thread.start()
                try:
                    sender.start(10)
                    receiver.http("POST", route + "/knownhosts",
                                  {"host": LOOPBACK, "port": proxy.server_address[1]})

                    def finished():
                        if not target.exists():
                            return False
                        require(target.is_file() and sha256(target.read_bytes()).digest() == expected,
                                "receiver installed corrupt or incomplete content")
                        return progress() == 100

                    wait_for("complete file from the original publisher", 25, finished)
                finally:
                    sender.stop()
                    receiver.stop()
                    proxy.shutdown()
                    thread.join()

            transferred = sum(chunks)
            # Prefixes may be reused, discarded or verified later. Full good
            # pieces must be reused; their bytes exceed the framing allowance.
            good_bytes = sum(map(len, complete.values()))
            minimum = len(payload) - saved_bytes + damaged_bytes
            maximum = len(payload) - good_bytes + 512 * 1024
            evidence(f"Same-source restart: damaged={damaged_bytes} bytes, good retained={good_bytes} bytes, "
                     f"downstream={transferred} bytes, allowed=[{minimum},{maximum}]")
            require(maximum < len(payload), "fixture cannot distinguish full re-download")
            require(minimum <= transferred <= maximum, "resume did not repair only missing/damaged payload bytes")
            require(not stage.exists(), "completed stage was not removed")
            require(not stopped_data(receiver, "SELECT path FROM partial_files WHERE folder=?", (fid,)),
                    "completed partial metadata remains")
            require(not stopped_data(receiver, "SELECT piece FROM partial_stage_progress WHERE folder=?", (fid,)),
                    "completed progress rows remain")
            [(raw_entry,)] = stopped_data(receiver, "SELECT entry FROM files WHERE folder=? AND path=?",
                                         (fid, name.encode("ascii")))
            committed = decode(raw_entry)
            require(committed[b"sig"] == signature and committed[b"have"] == count,
                    "committed file is not the original complete signed version")
            receiver.start(10)
            require(finished(), "restarted receiver lost the exact completed file")
        finally:
            receiver.stop()
            sender.stop()


class VolumeRestartTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    def test_standard_share_restarts_preserve_identity_and_pause_ab(self):
        restart(self.command, self.peer_command, "A/B")

    @requires_version("v2", feature="sync")
    def test_standard_share_restarts_preserve_identity_and_pause_gh(self):
        restart(self.command, self.peer_command, "G/H", fmt="gh")

    @requires_version("v2", feature="encrypted-replicas")
    def test_encrypted_share_restart_preserves_identity_and_pause(self):
        restart(self.command, self.peer_command, "D/E", fmt="def")

    @requires_version("v2", feature="sync")
    def test_reconnect_to_empty_root_preserves_signed_history(self):
        reconnect_restart(self.command, self.peer_command, "target")

    @requires_version("v2", feature="archive")
    def test_read_only_archive_persists_across_restart(self):
        receiving_restart(self.command, self.peer_command, "target")

    @requires_version("v2", feature="recovery")
    def test_partial_download_resumes_after_restart(self):
        resume_restart(self.command, self.peer_command, "target")

    @requires_version("v2", feature="recovery")
    def test_corrupted_cached_piece_is_repaired_after_restart(self):
        resume_restart(self.command, self.peer_command, "target", damage=True)
