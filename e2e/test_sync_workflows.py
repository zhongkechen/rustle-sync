# SPDX-License-Identifier: MPL-2.0

"""Synchronization and user-visible filesystem workflows."""

from contextlib import closing
from hashlib import shake_256
import os
import sqlite3
import time

from fixtures import DaemonTestCase
from http_helpers import wait_until
from profiles import requires_version
from sync_scenarios import wait_for, write
from xattr_helpers import getxattr, listxattr, removexattr, setxattr


class SyncWorkflowTests(DaemonTestCase):
    @requires_version("rustle", feature="sync")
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
    def test_b_key_keeps_local_mutations_from_the_writer(self):
        self.check_read_only_isolation("ab")

    @requires_version("v3", feature="sync")
    def test_h_key_keeps_local_mutations_from_the_writer(self):
        self.check_read_only_isolation("gh")

    @requires_version("v2", feature="sync")
    def test_e_key_keeps_local_mutations_from_the_writer(self):
        self.check_read_only_isolation("def")

    def check_read_only_isolation(self, share_format):
        owner = self.start_node("owner", command=self.peer_command)
        reader = self.start_node("reader")
        edit = "edited.txt"
        delete = "deleted.txt"
        added = "added.txt"
        inbound = "inbound.txt"
        for name in (edit, delete, inbound):
            write(owner, name, b"initial owner content")
        created = owner.add(share_format)
        joined = reader.add(share_format, created["read_key"])
        self.assertFalse(reader.http("GET", f"folders/{joined['id']}")["iswritable"])
        reader.connect(joined["id"], owner)
        wait_for("initial contents to reach the reader", 20,
                 lambda: all((reader.share / name).is_file() for name in (edit, delete, inbound)))

        write(reader, added, b"local addition")
        write(reader, edit, b"local overwrite")
        (reader.share / delete).unlink()
        reader.http("POST", f"folders/{joined['id']}/rescan")
        write(owner, inbound, b"new owner version")
        wait_for("owner update to reach the reader after the local mutations", 20,
                 lambda: (reader.share / inbound).read_bytes() == b"new owner version")

        deadline = time.monotonic() + 2

        def owner_unchanged():
            self.assertFalse((owner.share / added).exists())
            self.assertEqual((owner.share / edit).read_bytes(), b"initial owner content")
            self.assertEqual((owner.share / delete).read_bytes(), b"initial owner content")
            return time.monotonic() >= deadline

        wait_for("read-only mutations to stay local across sync cycles", 4, owner_unchanged)

    @requires_version("v3", feature="sync")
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

    @requires_version("v3", feature="metadata")
    def test_read_only_symlinks_accept_updates_and_deletions_after_restart(self):
        self.check_symlink_restart(writable=False)

    @requires_version("v3", feature="metadata")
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
        wait_until(lambda: updated.is_symlink() and removed.is_symlink())

        def signed_entry():
            uri = (receiver.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                return db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                                  (fid, b"updated")).fetchone()[0]

        before = signed_entry()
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

    @requires_version("v3", feature="metadata")
    def test_symlinks_xattrs_and_directory_metadata_sync_between_nodes(self):
        sender, receiver = self.start_node("sender", command=self.peer_command), self.start_node("receiver")
        left, right = sender.share, receiver.share
        for root in (left, right):
            (root / ".sync").mkdir(parents=True)
            (root / ".sync" / "StreamsList").write_bytes(b"user.rsl_fixture\n")

        sub = left / "nested"
        sub.mkdir()
        data_file = sub / "data.txt"
        data_file.write_bytes(b"hello xattr")
        setxattr(data_file, b"user.rsl_fixture", b"v1-attr", follow_symlinks=False)
        os.chmod(sub, 0o750)
        os.symlink(b"nested/data.txt", left / "rel_link")
        os.symlink(b"rel_link", left / "chain")
        os.symlink(b"../dangling.dat", left / "nested" / "dangling_link")
        os.symlink(data_file, left / "abs_link")
        os.utime(sub, (1700005000, 1700005000))

        share = sender.add("ab")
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
        self.assertEqual((right / "nested").stat().st_mode & 0o777, 0o750)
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

    @requires_version("v3", feature="sync")
    def test_daemon_g_to_g_and_h_bidirectional_sync(self):
        sender, writer, reader = (self.start_node("g1", command=self.peer_command),
                                  self.start_node("g2"), self.start_node("h", command=self.peer_command))
        source = sender.share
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

        owner = sender.add("gh")
        written = writer.add("gh", owner["key"])
        joined = reader.add("gh", owner["read_key"])
        writer.connect(written["id"], sender)
        reader.connect(joined["id"], sender)

        for target in (writer.share, reader.share):
            wait_until(lambda: all((target / name).is_file() and (target / name).read_bytes() == payload
                                   for name, payload in expected.items()), timeout=15)
            link = target / "nested/link.txt"
            wait_until(link.is_symlink, timeout=15)
            self.assertEqual(os.readlink(link), "../hello.txt")

        (writer.share / "hello.txt").write_bytes(b"updated by g2")
        (writer.share / "from_g2.txt").write_bytes(b"created on g2")
        writer.http("POST", f"folders/{written['id']}/rescan")
        for target in (source, reader.share):
            added = target / "from_g2.txt"
            wait_until(lambda: (target / "hello.txt").read_bytes() == b"updated by g2"
                       and added.is_file() and added.read_bytes() == b"created on g2", timeout=15)

        (reader.share / "ro_only.txt").write_bytes(b"must not propagate")
        reader.http("POST", f"folders/{joined['id']}/rescan")
        time.sleep(0.4)
        self.assertFalse((source / "ro_only.txt").exists())
        self.assertFalse((writer.share / "ro_only.txt").exists())

        (source / "from_g2.txt").unlink()
        sender.http("POST", f"folders/{owner['id']}/rescan")
        wait_until(lambda: not (writer.share / "from_g2.txt").exists()
                   and not (reader.share / "from_g2.txt").exists(), timeout=15)
