# SPDX-License-Identifier: MPL-2.0

"""Reject inconsistent v1 volumes without repairing or rewriting them."""

from contextlib import closing
import sqlite3
import subprocess

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class InvalidVolumeTests(DaemonTestCase):
    def check_volume(self, sql, match, *, disconnect=False, settings_only=False):
        node = self.make_node("target")
        db_path = node.state / "rustle-sync.sqlite3"
        payload = b"this version must remain unchanged"
        try:
            node.start(10)
            if settings_only:
                node.http("PATCH", "client/settings", {"devicename": "saved name"})
            else:
                owner = node.add("ab")
                write(node, "one", payload)
                with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                    wait_for("signed file index", 10, lambda: db.execute(
                        "SELECT 1 FROM files WHERE folder=? AND path=?", (owner["id"], b"one")
                    ).fetchone() is not None)
                if disconnect:
                    node.http("PATCH", f"folders/{owner['id']}", {"synclevel": 0})
        finally:
            node.stop()

        # Corrupt one field on a stopped volume.
        with closing(sqlite3.connect(db_path)) as db, db:
            self.assertEqual(db.execute(sql).rowcount, 1)
        before = db_path.read_bytes()
        try:
            refused = subprocess.run(
                node.launch_command(), cwd=node.root, capture_output=True, text=True, timeout=8,
            )
        except subprocess.TimeoutExpired:
            self.fail("daemon stayed running with inconsistent data")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(match, refused.stderr.lower())
        self.assertEqual(db_path.read_bytes(), before, "refusal rewrote the database")
        if not settings_only:
            self.assertEqual((node.share / "one").read_bytes(), payload)

    @requires_version("rustle", feature="management")
    def test_refuses_populated_v1_volume_without_peer_id(self):
        self.check_volume(
            "DELETE FROM settings WHERE name='peer_id'", "missing peer id",
        )

    @requires_version("rustle", feature="management")
    def test_refuses_v1_index_path_that_differs_from_signed_path(self):
        self.check_volume(
            "UPDATE files SET path=x'6f74686572' WHERE path=x'6f6e65'",
            "file index path mismatch",
        )

    @requires_version("rustle", feature="management")
    def test_refuses_v1_settings_without_peer_id_even_before_first_share(self):
        self.check_volume("DELETE FROM settings WHERE name='peer_id'", "missing peer id", settings_only=True)

    @requires_version("rustle", feature="management")
    def test_refuses_v1_path_mismatch_while_disconnected(self):
        self.check_volume(
            "UPDATE files SET path=x'6f74686572' WHERE path=x'6f6e65'",
            "file index path mismatch", disconnect=True,
        )
