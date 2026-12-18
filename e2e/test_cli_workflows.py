# SPDX-License-Identifier: MPL-2.0

"""Installed CLI commands exercising live shares and stopped-state import."""

from contextlib import closing
from hashlib import sha1, shake_256
import json
import sqlite3
import subprocess

from client_adapters import cli_invocation
from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


# A fixed, synthetic A key (seed bytes 0..19) and its corresponding share ID.
MIGRATION_KEY = b"AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTC"
MIGRATION_SHARE = bytes.fromhex("aa4faddf71c1df352a1b563130efa76b0b08a430")


def stopped_share_fixture(original, share):
    """Write the minimal legacy layout for a share with an empty signed index."""
    original.mkdir()
    marker = share / ".sync" / "ID"
    marker.parent.mkdir()
    marker.write_bytes(MIGRATION_SHARE + (11).to_bytes(8, "little"))
    records = (b"6:device16:Migration source7:foldersl"
               b"d2:fcd7:db_name8:share.db"
               b"e9:folder_idi11e3:keyd6:secret33:" + MIGRATION_KEY +
               b"e4:path10:/old-share7:ui_name14:Imported shareeee")
    guard = sha1(b"d" + records).hexdigest().encode()
    (original / "sync.dat").write_bytes(b"d10:.fileguard40:" + guard + records)
    with closing(sqlite3.connect(original / "share.db")) as db, db:
        db.execute("CREATE TABLE files (path TEXT PRIMARY KEY, data BLOB)")
        db.execute("CREATE TABLE meta (hash BLOB PRIMARY KEY, data BLOB)")


class CLIWorkflowTests(DaemonTestCase):
    port_pairs = 4  # Two importer directions, each with and without a source ID.

    def run_cli(self, *args):
        result = subprocess.run(cli_invocation(self.command, *map(str, args)), cwd=self.root,
                                capture_output=True, text=True, timeout=40)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    @requires_version("v2", feature="sync")
    def test_cli_list_pull_resume_publish_and_delete_against_running_daemon(self):
        daemon = self.start_node("cli-peer", command=self.peer_command)
        fixture = shake_256(b"CLI streaming fixture").digest(2 * 1024 * 1024 + 17)
        name = "nested/large.bin"
        owner = daemon.add("gh")
        write(daemon, name, fixture)
        key_file = self.root / "cli.key"
        key_file.write_text(owner["key"])
        key_file.chmod(0o600)
        peer = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file)
        # Readiness is the same wire-visible behavior the user sees, not an
        # index or management operation implemented by the assisting peer.
        wait_for("CLI list to show the published fixture", 15,
                 lambda: name in self.run_cli(*peer, "list", "--all"))
        pulled = self.root / "pulled"
        self.run_cli(*peer, "pull", pulled)
        self.assertEqual((pulled / name).read_bytes(), fixture)

        resumed = self.root / "resumed"
        cache = self.root / "resume-cache"
        self.run_cli(*peer, "resume", name, resumed, cache)
        self.assertEqual((resumed / name).read_bytes(), fixture)

        local = self.root / "publish.txt"
        local.write_bytes(b"published by the CLI")
        uploaded = "nested/uploaded.txt"
        self.run_cli(*peer, "publish", local, "--remote-path", uploaded)
        remote_file = daemon.share / uploaded
        wait_for("CLI publication to appear on the daemon filesystem", 15,
                 lambda: remote_file.is_file() and remote_file.read_bytes() == local.read_bytes())
        self.run_cli(*peer, "pull", pulled)
        self.assertEqual((pulled / uploaded).read_bytes(), local.read_bytes())
        self.run_cli(*peer, "delete", uploaded)
        wait_for("CLI deletion to remove the daemon file", 15, lambda: not remote_file.exists())
        self.run_cli(*peer, "pull", pulled, "--delete")
        self.assertFalse((pulled / uploaded).exists())
        self.assertEqual((pulled / name).read_bytes(), fixture)


    @requires_version("v2", feature="migration")
    def test_old_daemon_formats_are_rejected_without_rewriting(self):
        for old_format in ("rust-json", "unversioned-sqlite", "future-sqlite"):
            with self.subTest(old_format=old_format):
                node = self.make_node(old_format)
                v1 = node.state / "rustle-sync.sqlite3"
                if old_format == "rust-json":
                    old = node.state / "state.json"
                    old.write_bytes(b'{"peer":[1,2,3]}')
                    expected = "legacy rust"
                else:
                    old = v1
                    with closing(sqlite3.connect(old)) as db, db:
                        db.execute("CREATE TABLE marker (val TEXT)")
                        db.execute("INSERT INTO marker VALUES ('unchanged')")
                        if old_format == "future-sqlite":
                            db.execute("PRAGMA application_id = 1381190739")
                            db.execute("PRAGMA user_version = 99")
                    expected = "unsupported shared state format"
                before = old.read_bytes()
                r = subprocess.run(node.launch_command(), cwd=node.root, capture_output=True,
                                   text=True, timeout=8)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(expected, r.stderr.lower())
                self.assertEqual(old.read_bytes(), before)
                self.assertFalse((node.state / "folders").exists())
                if old_format == "rust-json":
                    self.assertFalse(v1.exists())

    @requires_version("v2", feature="migration")
    def test_migration_report_distinguishes_preview_from_import(self):
        node = self.make_node("migration-report")
        original = node.root / "old"
        stopped_share_fixture(original, node.share)
        destination = node.root / "new-state"
        args = ("migrate", original, destination, "--map", f"/old-share={node.share}")

        preview = json.loads(self.run_cli(*args, "--dry-run"))
        self.assertFalse(destination.exists())
        imported = json.loads(self.run_cli(*args))
        self.assertTrue((destination / "rustle-sync.sqlite3").is_file())

        self.assertIs(preview.pop("dry_run", None), True)
        self.assertIs(imported.pop("dry_run", None), False)
        self.assertEqual(preview["folders"], 1)
        self.assertEqual(preview, imported)

    @requires_version("v2", feature="migration")
    def test_migration_persists_device_identity_before_start(self):
        source_id = bytes(range(20))
        for expected in (None, source_id):
            with self.subTest(source_has_id=expected is not None):
                tag = "preserved" if expected is not None else "generated"
                node = self.make_node(tag)
                original = node.root / "old"
                stopped_share_fixture(original, node.share)
                if expected is not None:
                    records = b"7:peer_id20:" + expected + b"e"
                    digest = sha1(b"d" + records).hexdigest().encode()
                    (original / "settings.dat").write_bytes(b"d10:.fileguard40:" + digest + records)

                result = subprocess.run(
                    cli_invocation(self.command, "migrate", str(original), str(node.state),
                     "--map", f"/old-share={node.share}"), cwd=node.root,
                    capture_output=True, text=True, timeout=40,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["folders"], 1)
                db_uri = (node.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro"
                with closing(sqlite3.connect(db_uri, uri=True)) as db:
                    row = db.execute("SELECT value FROM settings WHERE name = 'peer_id'").fetchone()
                self.assertIsNotNone(row, "migration returned before persisting the device ID")
                peer_id = json.loads(row[0])
                self.assertRegex(peer_id, r"^[0-9a-f]{40}$")
                if expected is not None:
                    self.assertEqual(peer_id, expected.hex())

                for _ in range(2):
                    try:
                        node.start(10)
                        client = node.http("GET", "client")
                        self.assertEqual(client["peerid"], peer_id)
                        self.assertTrue(client["paused"])
                        folder, = node.http("GET", "folders")["folders"]
                        self.assertEqual(folder["path"], str(node.share))
                    finally:
                        node.stop()

    @requires_version("v2", feature="migration")
    def test_migrate_stopped_share_then_serve_and_sync_both_directions(self):
        migrated = self.make_node("migrated")
        peer = self.start_node("peer", command=self.peer_command)
        original = self.root / "old-state"
        stopped_share_fixture(original, migrated.share)
        write(migrated, "retained.txt", b"local file from the stopped share")
        imported = self.run_cli("migrate", original, migrated.state, "--map", f"/old-share={migrated.share}")
        self.assertEqual(json.loads(imported)["folders"], 1)
        with closing(sqlite3.connect((migrated.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("PRAGMA application_id").fetchone(), (1381190739,))
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT id FROM folders").fetchone(), ("11",))
        self.assertFalse((migrated.state / "state.json").exists())

        migrated.start(10)
        self.assertTrue(migrated.http("GET", "client")["paused"])
        self.assertEqual(migrated.http("GET", "client/settings")["devicename"], "Migration source")
        folder, = migrated.http("GET", "folders")["folders"]
        self.assertEqual(folder["name"], "Imported share")
        self.assertEqual(folder["path"], str(migrated.share))
        joined = peer.add("ab", MIGRATION_KEY.decode())
        peer.connect(joined["id"], migrated)
        self.assertFalse(migrated.http("PATCH", "client", {"paused": False})["paused"])

        received = peer.share / "retained.txt"
        wait_for("peer to receive the file retained by the migrated share", 25,
                 lambda: received.is_file() and received.read_bytes() == b"local file from the stopped share")
        write(peer, "new.txt", b"new file from peer after migration")
        imported_file = migrated.share / "new.txt"
        wait_for("migrated share to receive a new file from a live peer", 25,
                 lambda: imported_file.is_file() and imported_file.read_bytes() == b"new file from peer after migration")
