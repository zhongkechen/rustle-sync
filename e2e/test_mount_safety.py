# SPDX-License-Identifier: MPL-2.0

"""Exercise root identity without privileged mounts or real user data."""

from contextlib import closing
import json
import os
import sqlite3
import sys

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class MountSafetyTests(DaemonTestCase):
    def mount_replacement(self, *, legacy):
        owner = self.start_node("owner")
        peer = self.start_node("follower", command=self.peer_command)
        registration = owner.add("ab")
        fid = registration["id"]
        follow = peer.add("ab", registration["read_key"])
        peer.connect(follow["id"], owner)
        # Also let the owner see the live follower; the empty mountpoint must
        # not take deletion precedence over a peer with the original data.
        owner.connect(fid, peer)

        filename = "keep.txt"
        payload = b"original contents in the mounted share"
        write(owner, filename, payload)
        received = peer.share / filename
        wait_for("first payload", 12,
                 lambda: received.is_file() and received.read_bytes() == payload)
        database = owner.state / "rustle-sync.sqlite3"

        def signed_file():
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                                  (fid, filename.encode())).fetchone()

        before = signed_file()
        self.assertIsNotNone(before, "initial transfer requires a signed entry")
        parked = owner.root / "unmounted-data"
        if legacy:
            owner.stop()
            with closing(sqlite3.connect(database)) as db, db:
                raw = db.execute("SELECT config FROM folders WHERE id=?", (fid,)).fetchone()[0]
                config = json.loads(raw)
                config.pop("root_identity", None)
                config.pop("root_volume_uuid", None)
                config.pop("root_id_hash", None)
                config.pop("root_subvolume", None)
                db.execute("UPDATE folders SET config=? WHERE id=?", (json.dumps(config), fid))

        # Renaming the real directory and providing an empty replacement at
        # the same path deterministically simulates exposing a mountpoint.
        owner.share.rename(parked)
        owner.share.mkdir()

        def mount_alert():
            return any(
                alert["folder"] == fid and "restore the original mount" in alert["message"]
                for alert in owner.http("GET", "alerts")["alerts"]
            )

        def protected():
            self.assertEqual(signed_file(), before, "replacement root changed the signed index")
            self.assertTrue(received.exists(), "replacement root published a false deletion")
            return mount_alert()

        if legacy:
            owner.start(10)
        wait_for("root identity alert without any deletion", 12, protected)
        if not legacy:
            owner.stop()
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("DELETE FROM diagnostic_alerts WHERE folder=?", (fid,))
            owner.start(10)
            wait_for("a fresh root identity alert after restart", 12, protected)
        self.assertEqual(received.read_bytes(), payload)
        self.assertEqual((parked / filename).read_bytes(), payload)

        owner.share.rmdir()
        parked.rename(owner.share)
        wait_for("root identity alert to clear", 12, lambda: not mount_alert())
        self.assertEqual((owner.share / filename).read_bytes(), payload)
        self.assertEqual(received.read_bytes(), payload)
        (owner.share / filename).unlink()
        wait_for("real deletion on restored root to reach peer", 12, lambda: not received.exists())

    @requires_version("v2", feature="sync")
    def test_empty_replacement_root_does_not_publish_deletions_even_after_restart(self):
        self.mount_replacement(legacy=False)

    @requires_version("v2", feature="sync")
    def test_legacy_volume_does_not_bind_an_empty_replacement_root(self):
        self.mount_replacement(legacy=True)


    @requires_version("v2", feature="sync")
    def test_root_device_renumber_requires_proven_volume_and_same_inode(self):
        owner = self.start_node("owner")
        peer = self.start_node("follower", command=self.peer_command)
        registration = owner.add("ab")
        fid = registration["id"]
        follow = peer.add("ab", registration["read_key"])
        peer.connect(follow["id"], owner)
        owner.connect(fid, peer)
        payload = b"original verified mount"
        filename = "keep.txt"
        write(owner, filename, payload)
        received = peer.share / filename
        wait_for("initial payload", 12, lambda: received.is_file() and received.read_bytes() == payload)

        database = owner.state / "rustle-sync.sqlite3"
        def config():
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                raw = db.execute("SELECT config FROM folders WHERE id=?", (fid,)).fetchone()[0]
                return json.loads(raw)

        def signed_file():
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                                  (fid, filename.encode())).fetchone()

        status = owner.share.stat()
        actual = [status.st_dev, status.st_ino]
        wait_for("root bound", 12, lambda: config().get("root_identity") == actual)
        uuid = config().get("root_volume_uuid")
        marker = owner.share / ".sync" / "ID"
        from hashlib import sha256
        raw_marker = marker.read_bytes()
        self.assertEqual(len(raw_marker), 28)
        self.assertEqual(raw_marker[-8:], int(fid).to_bytes(8, "little", signed=True))
        self.assertEqual(config().get("root_id_hash"), sha256(raw_marker).hexdigest())
        if sys.platform == "darwin":
            self.assertRegex(uuid or "", r"^[0-9a-f]{32}$",
                             "macOS APFS observations must persist a real volume UUID")
        elif sys.platform != "linux":
            self.assertIsNone(uuid)
        native_fs = os.environ.get("RUSTLE_SYNC_TEST_FS")
        subvolume = config().get("root_subvolume")
        if native_fs:
            self.assertRegex(uuid or "", r"^[0-9a-f]{32}$",
                             f"{native_fs} must return its actual filesystem UUID")
            if native_fs == "btrfs":
                self.assertRegex(subvolume or "", r"^[0-9a-f]{48}$")
            else:
                self.assertIsNone(subvolume)

        def restart_with(pair, volume, *, absent=False, simulate_stamps=False, sub=subvolume):
            owner.stop()
            if absent:
                (owner.share / filename).unlink(missing_ok=True)
            with closing(sqlite3.connect(database)) as db, db:
                raw = db.execute("SELECT config FROM folders WHERE id=?", (fid,)).fetchone()[0]
                saved = json.loads(raw)
                saved["root_identity"] = pair
                if volume is None:
                    saved.pop("root_volume_uuid", None)
                    saved.pop("root_subvolume", None)
                else:
                    saved["root_volume_uuid"] = volume
                    if sub is None:
                        saved.pop("root_subvolume", None)
                    else:
                        saved["root_subvolume"] = sub
                db.execute("UPDATE folders SET config=? WHERE id=?", (json.dumps(saved), fid))
                if simulate_stamps:
                    from disk_contract import decode, encode
                    # The former OS device number is also persisted in file
                    # fingerprints. Simulate it without touching signed bytes.
                    for path, raw_stamp in db.execute(
                        "SELECT path,stamp FROM files WHERE folder=? AND stamp IS NOT NULL", (fid,)
                    ).fetchall():
                        stamp = decode(raw_stamp)
                        position = 1 if stamp[0] == b"xattr" else 0
                        if stamp[position] == actual[0]:
                            stamp[position] = pair[0]
                            db.execute("UPDATE files SET stamp=? WHERE folder=? AND path=?",
                                       (encode(stamp), fid, path))
                db.execute("DELETE FROM diagnostic_alerts WHERE folder=?", (fid,))
            owner.start(10)

        def mount_alert():
            return any(
                alert["folder"] == fid and "restore the original mount" in alert["message"]
                for alert in owner.http("GET", "alerts")["alerts"]
            )

        renumbered = [actual[0] ^ 1, actual[1]]
        if uuid:
            # Simulate device renumbering by changing only persisted st_dev.
            # Native volume lookup remains real and must match independently.
            original_entry = signed_file()
            restart_with(renumbered, uuid, simulate_stamps=True)
            wait_for("verified volume rebinds the new device number", 12,
                     lambda: config().get("root_identity") == actual and not mount_alert())
            self.assertEqual(config()["root_volume_uuid"], uuid)
            write(owner, "after-renumber.txt", b"scan resumed")
            path = peer.share / "after-renumber.txt"
            wait_for("new changes reach the peer", 12,
                     lambda: path.is_file() and path.read_bytes() == b"scan resumed")
            self.assertEqual(signed_file(), original_entry,
                             "renumbering alone must not re-sign an unchanged file")
            payload = b"genuine edit after renumber"
            write(owner, filename, payload)
            wait_for("genuine edit is still propagated", 12,
                     lambda: received.is_file() and received.read_bytes() == payload)
            self.assertNotEqual(signed_file(), original_entry)

        # While the root is connected and empty, none of these mismatches may
        # publish a tombstone or silently rewrite the stored identity.
        before = signed_file()
        self.assertIsNotNone(before)
        different = "f" * 32 if uuid != "f" * 32 else "e" * 32
        for pair, volume in (
            (renumbered, None),                 # legacy cannot prove continuity
            (actual, different),                # different/unavailable volume, same inode
            ([actual[0], actual[1] ^ 1], uuid),   # same volume, different directory
        ):
            restart_with(pair, volume, absent=True)
            wait_for("root identity mismatch", 12, mount_alert)
            self.assertEqual(signed_file(), before)
            self.assertEqual(received.read_bytes(), payload)
            self.assertEqual(config()["root_identity"], pair)
            self.assertEqual(config().get("root_volume_uuid"), volume)
        if subvolume:
            other_subvolume = subvolume[:16] + ("ab" * 16 if subvolume[16:] != "ab" * 16 else "cd" * 16)
            restart_with(actual, uuid, absent=True, sub=other_subvolume)
            wait_for("different Btrfs subvolume is rejected", 12, mount_alert)
            self.assertEqual(signed_file(), before)
            self.assertEqual(received.read_bytes(), payload)
            self.assertEqual(config().get("root_subvolume"), other_subvolume)
        # Restoring the genuine root permits the real local deletion.
        restart_with(actual, uuid, absent=True)
        wait_for("verified root resumes legitimate deletion", 12,
                 lambda: not received.exists() and not mount_alert())

    @requires_version("v2", feature="sync")
    def test_full_share_id_is_required_and_copy_cannot_authorize_replacement(self):
        owner = self.start_node("owner")
        peer = self.start_node("follower", command=self.peer_command)
        registration = owner.add("ab")
        fid = registration["id"]
        follow = peer.add("ab", registration["read_key"])
        peer.connect(follow["id"], owner)
        owner.connect(fid, peer)
        write(owner, "keep.txt", b"must not disappear")
        received = peer.share / "keep.txt"
        wait_for("initial data", 12, lambda: received.is_file())
        database = owner.state / "rustle-sync.sqlite3"
        marker = owner.share / ".sync" / "ID"
        original = marker.read_bytes()
        def signed_file():
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                                  (fid, b"keep.txt")).fetchone()
        before = signed_file()
        self.assertIsNotNone(before)
        def blocked():
            self.assertEqual(signed_file(), before)
            self.assertEqual(received.read_bytes(), b"must not disappear")
            return any(alert["folder"] == fid and "restore the original mount" in alert["message"]
                       for alert in owner.http("GET", "alerts")["alerts"])
        owner.stop()
        (owner.share / "keep.txt").unlink()
        for replacement in (None, bytes([original[0] ^ 1]) + original[1:],
                            original[:-1] + bytes([original[-1] ^ 1])):
            marker.unlink(missing_ok=True)
            if replacement is not None:
                marker.write_bytes(replacement)
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("DELETE FROM diagnostic_alerts WHERE folder=?", (fid,))
            owner.start(10)
            wait_for("missing or changed ID blocks deletion", 12, blocked)
            owner.stop()
            if replacement is None:
                self.assertFalse(marker.exists(), "must not recreate a bound ID")
        marker.write_bytes(original)
        parked = owner.root / "parked"
        owner.share.rename(parked)
        owner.share.mkdir()
        (owner.share / ".sync").mkdir()
        marker.write_bytes(original)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("DELETE FROM diagnostic_alerts WHERE folder=?", (fid,))
        owner.start(10)
        wait_for("copied ID cannot authorize a different directory", 12, blocked)
        owner.stop()
        marker.unlink()
        marker.parent.rmdir()
        owner.share.rmdir()
        parked.rename(owner.share)
        owner.start(10)
        wait_for("actual deletion after original root restoration", 12, lambda: not received.exists())
