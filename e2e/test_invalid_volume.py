# SPDX-License-Identifier: MPL-2.0

"""Reject inconsistent v1 volumes without repairing or rewriting them."""

from contextlib import closing
import json
import sqlite3
import subprocess

from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class InvalidVolumeTests(DaemonTestCase):
    def check_volume(self, sql, match, *, args=(), disconnect=False, settings_only=False):
        peer_command = self.peer_cli_command or self.command
        directions = [("target-writes", self.command, peer_command)]
        if peer_command != self.command:
            directions.append(("peer-writes", peer_command, self.command))

        for label, writer, reader in directions:
            with self.subTest(direction=label):
                node = self.make_node(label, command=writer)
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
                    self.assertEqual(db.execute(sql, args).rowcount, 1)
                before = db_path.read_bytes()
                node.command = reader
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

    def check_invalid_transfer_job(self, field, value, message):
        peer_command = self.peer_cli_command or self.command
        directions = [("target-writes", self.command, peer_command)]
        if peer_command != self.command:
            directions.append(("peer-writes", peer_command, self.command))
        for label, writer, reader in directions:
            with self.subTest(direction=label):
                node = self.make_node(label, command=writer)
                source = node.root / "job-source"
                contents = b"staged data must not be cleaned up on refusal"
                node.start(10)
                try:
                    source.write_bytes(contents)
                    job = node.http("POST", "jobs/send", {"paths": [str(source)], "ttl": 3600,
                                                          "searchlan": False})
                    self.assertEqual(job["state"], 7)
                finally:
                    node.stop()
                db_path = node.state / "rustle-sync.sqlite3"
                with closing(sqlite3.connect(db_path)) as db, db:
                    raw, = db.execute("SELECT data FROM transfer_jobs WHERE id=?", (job["id"],)).fetchone()
                    record = json.loads(raw)
                    staged = node.state / ".TransferJobs" / job["id"] / "staging" / source.name
                    self.assertEqual(staged.read_bytes(), contents)
                    # A successful DHT initialization would now write the missing ID.
                    db.execute("DELETE FROM settings WHERE name='dht_node_id'")
                    if field is None:
                        db.execute("DELETE FROM folders WHERE id=?", ("__job_" + job["id"],))
                    else:
                        record[field] = value(record[field]) if callable(value) else value
                    if field is not None:
                        db.execute("UPDATE transfer_jobs SET data=? WHERE id=?", (json.dumps(record), job["id"]))
                before = db_path.read_bytes()
                node.command = reader
                refused = subprocess.run(node.launch_command(), cwd=node.root, capture_output=True,
                                         text=True, timeout=8)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(message, refused.stderr.lower())
                self.assertEqual(db_path.read_bytes(), before)
                self.assertEqual(staged.read_bytes(), contents)
                self.assertEqual(source.read_bytes(), contents)

    @requires_version("rustle")
    def test_refuses_transfer_job_with_api_version_state(self):
        self.check_invalid_transfer_job("state", 13, "unsupported transfer job state")

    @requires_version("rustle")
    def test_refuses_transfer_job_with_wrong_direction(self):
        self.check_invalid_transfer_job("job_type", 5, "unsupported transfer job type")

    @requires_version("rustle")
    def test_refuses_transfer_job_with_inconsistent_staging_directory(self):
        self.check_invalid_transfer_job("staging_path", "/unexpected-stage", "unexpected transfer staging directory")

    @requires_version("rustle")
    def test_refuses_transfer_job_with_noncanonical_key(self):
        self.check_invalid_transfer_job("key", lambda key: " " + key, "noncanonical transfer share key")

    @requires_version("rustle")
    def test_refuses_active_transfer_job_without_registration(self):
        self.check_invalid_transfer_job(None, None, "active transfer job has no service registration")

    @requires_version("rustle")
    def test_refuses_protected_volume_without_plaintext_fallback(self):
        for existing in (False, True):
            with self.subTest(existing_plaintext_database=existing):
                node = self.make_node(f"protected-{existing}")
                database = node.state / "rustle-sync.sqlite3"
                if existing:
                    node.start(10)
                    node.stop()
                    before = database.read_bytes()
                marker = node.state / "volume.key"
                # Even a malformed protection marker must not trigger a
                # plaintext fallback or reinterpret an existing volume.
                marker.write_bytes(b"not a valid header")
                refused = subprocess.run(
                    node.launch_command(), cwd=node.root, capture_output=True, text=True, timeout=8,
                )
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("protected volume", refused.stderr.lower())
                self.assertEqual(marker.read_bytes(), b"not a valid header")
                if existing:
                    self.assertEqual(database.read_bytes(), before)
                else:
                    self.assertFalse(database.exists(), "refusal created a plaintext database")

    def check_unsupported_advanced_record(self, raw):
        self.check_volume(
            "INSERT INTO advanced_shares (folder,data) "
            "SELECT folder,? FROM files WHERE path=x'6f6e65'",
            "unsupported stored advanced share protocol or version", args=(raw,),
        )

    @requires_version("rustle")
    def test_refuses_unsupported_advanced_protocol(self):
        self.check_unsupported_advanced_record(b"d8:protocol11:advanced-pq7:versioni1ee")

    @requires_version("rustle")
    def test_refuses_unsupported_advanced_unknown_protocol(self):
        self.check_unsupported_advanced_record(b"d8:protocol7:unknown7:versioni1ee")

    @requires_version("rustle")
    def test_refuses_unsupported_advanced_version_only(self):
        self.check_unsupported_advanced_record(b"d7:versioni1ee")

    @requires_version("rustle")
    def test_refuses_unsupported_advanced_untagged(self):
        self.check_unsupported_advanced_record(b"de")

    @requires_version("rustle")
    def test_refuses_unsupported_advanced_wrong_version(self):
        self.check_unsupported_advanced_record(b"d8:protocol8:advanced7:versioni2ee")

    @requires_version("rustle")
    def test_refuses_populated_v1_volume_without_peer_id(self):
        self.check_volume(
            "DELETE FROM settings WHERE name='peer_id'", "missing peer id",
        )

    @requires_version("rustle")
    def test_refuses_v1_index_path_that_differs_from_signed_path(self):
        self.check_volume(
            "UPDATE files SET path=x'6f74686572' WHERE path=x'6f6e65'",
            "file index path mismatch",
        )

    @requires_version("rustle")
    def test_refuses_v1_settings_without_peer_id_even_before_first_share(self):
        self.check_volume("DELETE FROM settings WHERE name='peer_id'", "missing peer id", settings_only=True)

    @requires_version("rustle")
    def test_refuses_v1_path_mismatch_while_disconnected(self):
        self.check_volume(
            "UPDATE files SET path=x'6f74686572' WHERE path=x'6f6e65'",
            "file index path mismatch", disconnect=True,
        )
