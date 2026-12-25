# SPDX-License-Identifier: MPL-2.0

"""Synchronization and user-visible filesystem workflows."""

from contextlib import closing
from hashlib import shake_256
import os
from pathlib import Path
import sqlite3
import time

from disk_contract import data, decode
from fixtures import DaemonTestCase
from http_helpers import wait_until
from profiles import requires_version
from sync_scenarios import wait_for, write
from test_file_permissions import installed_mode_details
from xattr_helpers import getxattr, listxattr, removexattr, setxattr


class SyncWorkflowTests(DaemonTestCase):
    @requires_version("v2", feature="sync")
    def test_selective_read_only_seed_serves_later_selection(self):
        owner = self.start_node("seed-owner", command=self.peer_command)
        seed = self.start_node("selective-seed")
        receiver = self.start_node("selective-receiver")
        created = owner.add("ab")
        name, payload = "live.txt", b"read-only selective peer payload"
        write(owner, name, payload)

        def join(node):
            item = node.http("POST", "folders", {
                "path": str(node.share), "secret": created["read_key"],
                "selectivesync": True, "searchlan": False, "searchdht": False,
                "usetracker": False, "relay": False,
            })
            fid = item["id"]
            node.connect(fid, owner)
            route = f"folders/{fid}"
            def row():
                return next((r for r in node.http("GET", route + "/files")["files"]
                             if r["path"] == name), None)
            wait_for("read-only selective metadata", 20, row)
            self.assertFalse((node.share / name).exists())
            return fid, route, row

        seed_id, seed_route, seed_row = join(seed)
        receive_id, receive_route, receive_row = join(receiver)
        seed.http("PATCH", f"{seed_route}/files/{seed_row()['id']}", {"download": True})
        wait_for("seed has selected file", 20, lambda: (
            (seed.share / name).is_file() and (seed.share / name).read_bytes() == payload))
        owner.stop()
        for node, route in [(seed, seed_route), (receiver, receive_route)]:
            for host in node.http("GET", f"{route}/knownhosts")["knownhosts"]:
                node.http("DELETE", f"{route}/knownhosts/{host['id']}")

        # Only the read-only seed can advertise the file now. Receiver
        # declines unsolicited data until its explicit selection.
        baseline = seed.http("GET", "client/session")["completed_tunnels"]
        seed.connect(seed_id, receiver)
        receiver_peer = receiver.http("GET", "client")["peerid"]
        wait_for("authenticated selective peer observed by seed", 20, lambda: any(
            p["id"] == receiver_peer and p["online"]
            for p in seed.http("GET", f"{seed_route}/peers")["peers"]))
        wait_for("repeat sessions have settled with an unselected file", 25, lambda: (
            seed.http("GET", "client/session")["completed_tunnels"] >= baseline + 3))
        self.assertEqual(receive_row()["progress"], 0)
        self.assertFalse((receiver.share / name).exists())
        # Receiver has no known host for the seed and cannot dial it. Its
        # changed selection must be served on the seed's next inbound tunnel.
        self.assertFalse(receiver.http("GET", f"{receive_route}/knownhosts")["knownhosts"])
        receiver.http("PATCH", f"{receive_route}/files/{receive_row()['id']}", {"download": True})
        wait_for("later selection pulls from read-only seed with owner offline", 20, lambda: (
            (receiver.share / name).is_file() and (receiver.share / name).read_bytes() == payload))
        self.assertEqual((seed.share / name).read_bytes(), payload)

    @requires_version("v2", feature="sync")
    def test_offline_conflict_target_wins(self):
        self.check_offline_edit_conflict(target_wins=True)

    @requires_version("v2", feature="sync")
    def test_offline_conflict_target_loses(self):
        self.check_offline_edit_conflict(target_wins=False)

    def check_offline_edit_conflict(self, *, target_wins):
        target = self.start_node("offline-target")
        peer = self.start_node("offline-peer", command=self.peer_command)
        owner = peer.add("ab")
        fid = target.add("ab", owner["key"])["id"]
        route = f"folders/{fid}"
        name = "conflict.txt"
        common = b"common predecessor"
        target_edit = b"independent target edit"
        peer_edit = b"independent peer edit, different length"
        winner = target_edit if target_wins else peer_edit
        target.http("PATCH", route + "/prefs", {"deletetotrash": True})
        target.connect(fid, peer)

        def has_bytes(node, payload):
            path = node.share / name
            return path.is_file() and path.read_bytes() == payload

        def target_version():
            rows = data(target, "SELECT entry FROM files WHERE folder=? AND path=?",
                        (fid, name.encode()))
            return decode(rows[0][0]) if rows else None

        def observed(node, node_route, payload):
            if not has_bytes(node, payload):
                return False
            return any(row["path"] == name and row["size"] == len(payload)
                       and row["progress"] == 100
                       for row in node.http("GET", node_route + "/files")["files"])

        write(peer, name, common)
        wait_for("common predecessor committed on target", 20,
                 lambda: observed(target, route, common) and target_version() is not None)
        baseline = target_version()
        self.assertEqual(baseline[b"main"][b"state"], 1)
        self.assertEqual(baseline[b"main"][b"size"], len(common))
        self.assertEqual(target.http("GET", route + "/archive")["versions"], [])

        # Stop both processes. Restart only one at a time, so both edits
        # demonstrably descend from the common earlier version, not each other.
        target.stop()
        peer.stop()
        ordered = ((peer, peer_edit), (target, target_edit)) if target_wins else (
            (target, target_edit), (peer, peer_edit))
        local = None
        boundary = baseline[b"main"][b"time"]
        for node, payload in ordered:
            node.start(10)
            self.assertTrue(has_bytes(node, common))
            # Different owners compare signed logical seconds first. Wait past
            # the previous publication's upper bound, not a guessed sleep.
            wait_for("clock beyond previous signed version", 5, lambda: int(time.time()) > boundary)
            write(node, name, payload)
            if node is target:
                target.http("POST", route + "/rescan")
                wait_for("offline target edit indexed locally", 20,
                         lambda: observed(target, route, payload))
                local = target_version()
                self.assertIsNotNone(local)
                self.assertNotEqual(local[b"sig"], baseline[b"sig"])
                self.assertEqual(local[b"main"][b"size"], len(payload))
                self.assertGreater(local[b"main"][b"time"], boundary)
            else:
                # The assisting peer exposes no per-file state query. A
                # disposable read-only witness receives the independently
                # published bytes while the tested target is still stopped.
                peer.control("share_rescan", id=owner["id"])
                witness = self.start_node("offline-read-only-witness")
                witness_id = witness.add("ab", owner["read_key"])["id"]
                witness.connect(witness_id, peer)
                wait_for("witness receives independently published peer edit", 25,
                         lambda: has_bytes(witness, payload))
                witness.stop()
            boundary = max(int(time.time()), baseline[b"main"][b"time"] + 1,
                           local[b"main"][b"time"] if local else 0)
            node.stop()

        self.assertTrue(has_bytes(target, target_edit))
        self.assertTrue(has_bytes(peer, peer_edit))
        target.start(10)
        peer.start(10)
        # The target has its own accepted signed entry from offline scanning.
        # Wait for actual convergence, not just a locally visible file.
        wait_for("both independent edits converge on the later version", 25,
                 lambda: has_bytes(target, winner) and has_bytes(peer, winner))
        def committed_winner():
            entry = target_version()
            return (entry is not None and entry[b"main"][b"state"] == 1
                    and entry[b"main"][b"size"] == len(winner)
                    and (entry[b"sig"] == local[b"sig"] if target_wins
                         else entry[b"main"][b"time"] > local[b"main"][b"time"]))
        wait_for("winning signed target version committed", 10, committed_winner)
        accepted = target_version()
        if not target_wins:
            self.assertEqual(accepted[b"main"][b"owner"], baseline[b"main"][b"owner"])

        def check_archive():
            versions = [row for row in target.http("GET", route + "/archive")["versions"]
                        if row["path"] == name]
            if target_wins:
                self.assertEqual(versions, [])
            else:
                self.assertEqual(len(versions), 1)
                self.assertEqual(versions[0]["reason"], "replace")
                self.assertEqual(Path(versions[0]["archive_path"]).read_bytes(), target_edit)

        check_archive()
        target.http("POST", route + "/rescan")
        peer.stop()
        target.stop()
        target.start(10)
        self.assertTrue(has_bytes(target, winner))
        self.assertEqual(target_version()[b"sig"], accepted[b"sig"])
        check_archive()
        peer.start(10)
        # An outbound publication made after restart is a reconciliation
        # barrier; the old competing branch cannot replace the accepted one.
        marker = b"confirmed offline conflict reconciliation after restart"
        write(target, "restart-marker.txt", marker)
        wait_for("peer receives post-restart publication", 20,
                 lambda: (peer.share / "restart-marker.txt").is_file()
                 and (peer.share / "restart-marker.txt").read_bytes() == marker)
        self.assertTrue(has_bytes(target, winner))
        self.assertTrue(has_bytes(peer, winner))
        self.assertEqual(target_version()[b"sig"], accepted[b"sig"])
        check_archive()

    @requires_version("v2", feature="sync")
    def test_ignore_rules_protect_local_files_from_peer_updates_and_deletes(self):
        owner = self.start_node("owner", command=self.peer_command)
        reader = self.start_node("reader")
        share = owner.add("ab")
        fid = reader.add("ab", share["read_key"])["id"]
        route = f"folders/{fid}"
        reader.http("PATCH", route + "/prefs", {"override": True})
        reader.connect(fid, owner)
        write(owner, "protected.txt", b"initial")
        write(owner, "tree/shared.txt", b"shared")
        protected = reader.share / "protected.txt"
        shared = reader.share / "tree/shared.txt"
        wait_for("initial files", 20, lambda: protected.is_file() and shared.is_file())

        write(reader, ".sync/IgnoreList", b"protected.txt\n*.drop\n")
        reader.http("POST", route + "/rescan")
        wait_for("updated ignore rules", 15, lambda: "protected.txt" not in {
            row["path"] for row in reader.http("GET", route + "/files")["files"]
        })
        write(reader, "tree/local.drop", b"local")
        write(owner, "protected.txt", b"remote replacement")
        write(owner, "incoming.drop", b"ignored")
        write(owner, "control.txt", b"ordinary update")
        control = reader.share / "control.txt"
        wait_for("ordinary update after rule change", 20, control.is_file)
        self.assertEqual(protected.read_bytes(), b"initial")
        self.assertFalse((reader.share / "incoming.drop").exists())

        (owner.share / "protected.txt").unlink()
        (owner.share / "tree/shared.txt").unlink()
        (owner.share / "tree").rmdir()
        (owner.share / "control.txt").unlink()
        wait_for("ordinary file deletions", 20, lambda: not shared.exists() and not control.exists())
        self.assertEqual(protected.read_bytes(), b"initial")
        self.assertEqual((reader.share / "tree/local.drop").read_bytes(), b"local")
        self.assertFalse((reader.share / "incoming.drop").exists())

    @requires_version("v2", feature="sync")
    def test_background_bidirectional_updates_large_file_and_delete(self):
        a, b = self.start_node("a"), self.start_node("b", command=self.peer_command)
        left, right = a.share, b.share
        b_folder = b.add("ab")
        a_folder = a.add("ab", b_folder["key"])
        a.connect(a_folder["id"], b)
        (left / "sub").mkdir()
        source = left / "sub" / "payload"
        target = right / "sub" / "payload"
        contents = shake_256(b"large daemon fixture").digest(8 * 1024 * 1024 + 17)
        source.write_bytes(contents)
        wait_until(lambda: target.is_file() and target.read_bytes() == contents)

        a.http("PATCH", "client", {"paused": True})
        updated = b"change from passive peer"
        target.write_bytes(updated)
        a.http("PATCH", "client", {"paused": False})
        wait_until(lambda: source.is_file() and source.read_bytes() == updated)
        target.unlink()
        wait_until(lambda: not source.exists())
        self.assertTrue((left / ".sync" / "Archive" / "sub" / "payload").is_file())
        (right / "sub").rmdir()
        (right / "sub").write_bytes(b"directory replaced with file")
        wait_until(lambda: (left / "sub").is_file())
        (right / "sub").unlink()
        (right / "sub").mkdir()
        (right / "sub" / "child").write_bytes(b"file replaced with directory")
        wait_until(lambda: (left / "sub" / "child").is_file())

    @requires_version("v2", feature="metadata")
    def test_read_only_symlinks_accept_updates_and_deletions_after_restart(self):
        self.check_symlink_restart(writable=False)

    @requires_version("v2", feature="metadata")
    def test_writable_symlinks_keep_their_signed_versions_after_restart(self):
        self.check_symlink_restart(writable=True)

    def check_symlink_restart(self, *, writable):
        owner = self.start_node("symlink-owner", command=self.peer_command)
        receiver = self.start_node("symlink-receiver")
        created = owner.add("ab")
        joined = receiver.add("ab", created["key"] if writable else created["read_key"])
        fid = joined["id"]
        receiver.connect(fid, owner)
        receiver.http("PATCH", f"folders/{fid}/prefs", {"override": False})

        (owner.share / "updated").symlink_to("old-target")
        (owner.share / "removed").symlink_to("discarded-target")
        updated = receiver.share / "updated"
        removed = receiver.share / "removed"
        def signed_entry(path=b"updated"):
            uri = (receiver.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                row = db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                                 (fid, path)).fetchone()
                return row[0] if row is not None else None

        # Both backends install the link before committing its signed record.
        # Wait for both durable records as well as the filesystem state before
        # restarting, rather than racing the database transaction.
        wait_until(lambda: updated.is_symlink() and removed.is_symlink()
                   and os.readlink(updated) == "old-target"
                   and os.readlink(removed) == "discarded-target"
                   and signed_entry() is not None
                   and signed_entry(b"removed") is not None)
        before = signed_entry()
        self.assertIsNotNone(before)
        receiver.stop()
        receiver.start(10)
        if writable:
            marker = b"confirmed receiver rescan after restart"
            write(receiver, "scan-marker", marker)
            wait_until(lambda: (owner.share / "scan-marker").is_file()
                       and (owner.share / "scan-marker").read_bytes() == marker)
            self.assertEqual(signed_entry(), before, "unchanged symlink was signed again")

        replacement = owner.share / "replacement"
        replacement.symlink_to("new-target")
        os.replace(replacement, owner.share / "updated")
        (owner.share / "removed").unlink()
        wait_until(lambda: updated.is_symlink() and os.readlink(updated) == "new-target"
                   and not removed.is_symlink())

    @requires_version("v2", feature="metadata")
    def test_symlinks_xattrs_and_directory_metadata_sync_between_nodes(self):
        sender = self.start_node("sender", command=self.peer_command, posix_fs_acl_mode=2)
        receiver = self.start_node("receiver", posix_fs_acl_mode=2)
        left, right = sender.share, receiver.share
        share = sender.add("ab")
        for root in (left, right):
            (root / ".sync").mkdir(parents=True, exist_ok=True)
            (root / ".sync" / "StreamsList").write_bytes(b"user.rsl_fixture\n")

        # Publish the whole directory at once. A scan between mkdir and
        # utime can otherwise capture a different initial directory time.
        staged = sender.root / "staged-directory"
        staged.mkdir()
        (staged / "data.txt").write_bytes(b"hello xattr")
        setxattr(staged / "data.txt", b"user.rsl_fixture", b"v1-attr", follow_symlinks=False)
        os.symlink(b"../dangling.dat", staged / "dangling_link")
        os.chmod(staged, 0o750)
        os.utime(staged, (1700005000, 1700005000))
        sub = staged.rename(left / "nested")
        data_file = sub / "data.txt"
        os.symlink(b"nested/data.txt", left / "rel_link")
        os.symlink(b"rel_link", left / "chain")
        os.symlink(data_file, left / "abs_link")

        joined = receiver.add("ab", share["read_key"])
        receiver.connect(joined["id"], sender)

        wait_until(lambda: (
            (right / "rel_link").is_symlink()
            and (right / "nested" / "dangling_link").is_symlink()
            and (right / "nested" / "data.txt").is_file()
            and (right / "chain").is_symlink()
            and b"user.rsl_fixture" in {
                os.fsencode(name) for name in listxattr(right / "nested" / "data.txt", follow_symlinks=False)
            }
        ))
        self.assertEqual(os.readlink(os.fsencode(right / "rel_link")), b"nested/data.txt")
        self.assertEqual((right / "chain").read_bytes(), b"hello xattr")
        self.assertEqual(os.readlink(os.fsencode(right / "nested" / "dangling_link")), b"../dangling.dat")
        self.assertFalse((right / "abs_link").is_symlink())
        self.assertEqual(
            getxattr(right / "nested" / "data.txt", b"user.rsl_fixture", follow_symlinks=False),
            b"v1-attr",
        )
        directory_mode = (right / "nested").stat().st_mode & 0o777
        if directory_mode != 0o750:
            self.assertEqual(directory_mode, 0o750, installed_mode_details(
                receiver, joined["id"], share["read_key"], sub, directory_mode))
        wait_until(lambda: int((right / "nested").stat().st_mtime) == 1700005000)

        # Update symlink target, remove xattr, and delete dangling symlink
        tmp_link = left / ".tmp_relink"
        os.symlink(b"nested/other.txt", tmp_link)
        tmp_link.replace(left / "rel_link")
        removexattr(data_file, b"user.rsl_fixture", follow_symlinks=False)
        (left / "nested" / "dangling_link").unlink()

        wait_until(lambda: (
            (right / "rel_link").is_symlink()
            and os.readlink(os.fsencode(right / "rel_link")) == b"nested/other.txt"
            and not (right / "nested" / "dangling_link").is_symlink()
            and b"user.rsl_fixture" not in {
                os.fsencode(name) for name in listxattr(right / "nested" / "data.txt", follow_symlinks=False)
            }
        ))

    @requires_version("v3", feature="metadata")
    def test_download_after_directory_index_preserves_directory_mtime(self):
        owner = self.start_node("owner", command=self.peer_command)
        receiver = self.start_node("receiver")
        # Register the empty fixture first. Publish the prepared subtree in
        # one rename so a watcher cannot index it before its mtime is set.
        share = owner.add("ab")
        staged = owner.root / "staged-nested"
        staged.mkdir()
        nested = owner.share / "nested"
        payload = b"download after directory metadata"
        (staged / "child.txt").write_bytes(payload)
        expected = 1700005000
        os.utime(staged, (expected, expected))
        staged.rename(nested)
        joined = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": share["read_key"],
            "selectivesync": True, "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        fid = joined["id"]
        receiver.http("PATCH", f"folders/{fid}/prefs", {"placeholders": False})
        receiver.connect(fid, owner)
        remote_dir = receiver.share / "nested"
        delivered = remote_dir / "child.txt"

        def indexed():
            files = receiver.http("GET", f"folders/{fid}/files")["files"]
            return next((row for row in files if row["path"] == "nested/child.txt"), None)

        wait_for("published directory and its exact mtime", 15,
                 lambda: remote_dir.is_dir() and remote_dir.stat().st_mtime_ns == expected * 10**9)
        wait_for("indexed file before its data transfer", 15, indexed)
        self.assertFalse(delivered.exists())
        receiver.http("PATCH", f"folders/{fid}/files/{indexed()['id']}", {"download": True})
        wait_for("selected file contents", 20,
                 lambda: delivered.is_file() and delivered.read_bytes() == payload)
        wait_for("directory mtime after child installation", 10,
                 lambda: remote_dir.stat().st_mtime_ns == expected * 10**9)

    @requires_version("v2", feature="sync")
    def test_daemon_g_to_g_bidirectional_sync(self):
        self.check_g_h_sync(read_only=False)

    @requires_version("v2", feature="sync")
    def test_daemon_h_receives_without_publishing_local_edits(self):
        self.check_g_h_sync(read_only=True)

    def check_g_h_sync(self, *, read_only):
        owner = self.start_node("g-owner", command=self.peer_command)
        target = self.start_node("h-target" if read_only else "g-target")
        created = owner.add("gh")
        source = owner.share
        (source / "nested").mkdir()
        expected = {
            "hello.txt": b"hello sha256 share",
            "empty.txt": b"",
            "nested/中文.txt": "你好 G/H 共享".encode("utf-8"),
            "nested/big.bin": os.urandom(1200 * 1024),
        }
        for name, payload in expected.items():
            (source / name).write_bytes(payload)
        (source / "nested/link.txt").symlink_to("../hello.txt")

        joined = target.add("gh", created["read_key" if read_only else "key"])
        target.connect(joined["id"], owner)
        wait_until(lambda: all((target.share / name).is_file()
                               and (target.share / name).read_bytes() == payload
                               for name, payload in expected.items()), timeout=15)
        link = target.share / "nested/link.txt"
        wait_until(link.is_symlink, timeout=15)
        self.assertEqual(os.readlink(link), "../hello.txt")

        if read_only:
            (target.share / "ro_only.txt").write_bytes(b"must not propagate")
            target.http("POST", f"folders/{joined['id']}/rescan")
            name = "new-from-owner.txt"
            (source / "hello.txt").write_bytes(b"updated by owner")
            (source / name).write_bytes(b"added by owner")
            received = target.share / name
            wait_until(lambda: (target.share / "hello.txt").read_bytes() == b"updated by owner"
                       and received.is_file() and received.read_bytes() == b"added by owner", timeout=15)
            self.assertFalse((source / "ro_only.txt").exists())
        else:
            name = "from_g2.txt"
            (target.share / "hello.txt").write_bytes(b"updated by target")
            (target.share / name).write_bytes(b"created on target")
            target.http("POST", f"folders/{joined['id']}/rescan")
            added = source / name
            wait_until(lambda: (source / "hello.txt").read_bytes() == b"updated by target"
                       and added.is_file() and added.read_bytes() == b"created on target", timeout=15)

        (source / name).unlink()
        wait_until(lambda: not (target.share / name).exists(), timeout=15)

    @requires_version("v2", feature="sync")
    def test_filesystem_notifications_drive_sync_without_periodic_scan(self):
        sender = self.start_node("notify-sender", folder_rescan_interval=3600)
        receiver = self.start_node("notify-receiver", command=self.peer_command, folder_rescan_interval=3600)
        write(sender, "seed.txt", b"initial seed")
        created = sender.add("ab")
        joined = receiver.add("ab", created["read_key"])
        receiver.connect(joined["id"], sender)
        wait_for("initial seed file sync", 20,
                 lambda: (receiver.share / "seed.txt").is_file()
                 and (receiver.share / "seed.txt").read_bytes() == b"initial seed")

        # All subsequent mutations must propagate via OS notifications (inotify / FSEvents),
        # far sooner than the 3600s periodic rescan interval.
        live = sender.share / "nested" / "live.txt"
        live.parent.mkdir()
        live.write_bytes(b"created-via-notification")
        peer_live = receiver.share / "nested" / "live.txt"
        wait_for("created file synced via OS notification", 15,
                 lambda: peer_live.is_file() and peer_live.read_bytes() == b"created-via-notification")

        live.write_bytes(b"updated-via-notification")
        wait_for("updated file synced via OS notification", 15,
                 lambda: peer_live.is_file() and peer_live.read_bytes() == b"updated-via-notification")

        live.unlink()
        wait_for("deleted file synced via OS notification", 15,
                 lambda: not peer_live.exists())

        ignore_list = sender.share / ".sync" / "IgnoreList"
        ignore_list.parent.mkdir(exist_ok=True)
        ignore_list.write_text("*.ignored\n", encoding="utf-8")
        (sender.share / "skip.ignored").write_bytes(b"must stay local")
        (sender.share / "after-rule.txt").write_bytes(b"visible after rule")
        wait_for("post-rule file synced via OS notification", 15,
                 lambda: (receiver.share / "after-rule.txt").is_file()
                 and (receiver.share / "after-rule.txt").read_bytes() == b"visible after rule")
        self.assertFalse((receiver.share / "skip.ignored").exists())
