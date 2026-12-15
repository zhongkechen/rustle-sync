# SPDX-License-Identifier: MPL-2.0

"""Exercise root identity without privileged mounts or real user data."""

from contextlib import closing
import json
import sqlite3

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

    @requires_version("rustle", feature="sync")
    def test_empty_replacement_root_does_not_publish_deletions_even_after_restart(self):
        self.mount_replacement(legacy=False)

    @requires_version("rustle", feature="sync")
    def test_legacy_volume_does_not_bind_an_empty_replacement_root(self):
        self.mount_replacement(legacy=True)
