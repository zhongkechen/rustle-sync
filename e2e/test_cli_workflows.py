# SPDX-License-Identifier: MPL-2.0

"""Installed CLI commands exercising live shares and stopped-state import."""

from contextlib import closing
from hashlib import sha1, shake_256
import json
import sqlite3
import subprocess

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
    def run_cli(self, *args):
        result = subprocess.run([*self.command, *map(str, args)], cwd=self.root,
                                capture_output=True, text=True, timeout=40)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    @requires_version("rustle")
    def test_cli_list_pull_resume_publish_and_delete_against_running_daemon(self):
        daemon = self.start_node("cli-peer")
        fixture = shake_256(b"CLI streaming fixture").digest(2 * 1024 * 1024 + 17)
        name = "nested/large.bin"
        write(daemon, name, fixture)
        owner = daemon.add("gh")
        key_file = self.root / "cli.key"
        key_file.write_text(owner["key"])
        key_file.chmod(0o600)
        peer = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file)
        fid = owner["id"]
        wait_for("daemon file index before initial CLI list", 15, lambda: any(
            row["path"] == name for row in daemon.http("GET", f"folders/{fid}/files")["files"]
        ))
        self.assertIn(name, self.run_cli(*peer, "list", "--all"))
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

    @requires_version("rustle")
    def test_migrate_stopped_share_then_serve_and_sync_both_directions(self):
        migrated = self.make_node("migrated")
        peer = self.start_node("peer")
        original = self.root / "old-state"
        stopped_share_fixture(original, migrated.share)
        write(migrated, "retained.txt", b"local file from the stopped share")
        imported = self.run_cli("migrate", original, migrated.state, "--map", f"/old-share={migrated.share}")
        self.assertEqual(json.loads(imported)["folders"], 1)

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
