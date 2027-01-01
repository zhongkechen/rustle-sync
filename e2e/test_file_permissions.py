# SPDX-License-Identifier: MPL-2.0

"""Received permissions must keep managed files readable on Linux."""

import json
import os
from pathlib import Path
from stat import S_IMODE
import subprocess
import sys

from disk_contract import data, decode
from fixtures import DaemonTestCase
from profiles import requires_version
from reporting import UNREADABLE_SOURCE_PRECONDITION
from sync_scenarios import observe_for, wait_for
from wait_policy import quiet_window, wait_limit


def source_is_unreadable(path):
    """Actually attempt a read with the credentials inherited by the target."""
    try:
        with path.open("rb") as source:
            source.read(1)
    except PermissionError:
        return True
    return False


_MODE_PROBE = """
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys

db_path, folder, key, filename, checkout_python = json.load(sys.stdin)
checkout_python = Path(checkout_python)
if checkout_python.is_dir():
    sys.path.insert(0, str(checkout_python))
sys.path.insert(0, str(checkout_python.parent / "e2e"))
from disk_contract import decode

encrypted = key.startswith("D")
path = (os.fsencode(filename),)
if encrypted:
    try:
        from rustle_sync.encrypted import decrypt_manifest_main, encrypt_path
        from rustle_sync.protocol import StandardKey
    except ModuleNotFoundError as error:
        if error.name != "cryptography":
            raise
        print('"requires-cryptography"')
        sys.exit(0)
    enc_key = StandardKey(key).enc_key
    wire_path = encrypt_path(path, enc_key)
else:
    wire_path = path
with closing(sqlite3.connect(Path(db_path).as_uri() + "?mode=ro", uri=True)) as db:
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ValueError("unexpected index version")
    rows = db.execute("SELECT entry FROM files WHERE folder=? AND path=?",
                      (folder, b"/".join(wire_path))).fetchall()
if not rows:
    print("null")
else:
    [(raw,)] = rows
    main = decode(raw)[b"main"]
    logical = decrypt_manifest_main(main, enc_key) if encrypted else main

    def mode_field(record):
        value = record.get(b"perm")
        if b"perm" not in record:
            return "absent"
        return value if type(value) is int and 0 <= value <= 0o7777 else "invalid"

    print(json.dumps([mode_field(main), mode_field(logical)]))
"""


def installed_mode_details(receiver, folder, key, source, mode):
    source_mode = S_IMODE(source.stat().st_mode)
    prefix = f"source mode={source_mode:#06o}, installed mode={mode:#06o}"
    try:
        observed = None
        checkout_python = Path(__file__).resolve().parents[1] / "python"

        def indexed():
            nonlocal observed
            # The runner must not import either daemon implementation.
            # Pass the synthetic key through stdin only and discard child stderr.
            result = subprocess.run(
                [sys.executable, "-c", _MODE_PROBE],
                input=json.dumps([str(receiver.state / "rustle-sync.sqlite3"), folder,
                                  key, source.name, str(checkout_python)]),
                text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=3, check=True,
            )
            observed = json.loads(result.stdout)
            return observed is not None

        try:
            wait_for("receiver index entry for mode diagnosis", 2, indexed)
        except RuntimeError:
            return f"{prefix}; no committed receiver index entry yet"

        def mode_field(value):
            if type(value) is int and 0 <= value <= 0o7777:
                return f"{value:#06o}"
            return value if value in ("absent", "invalid") else "invalid"

        if observed == "requires-cryptography":
            return f"{prefix}; decoding encrypted permission requires Python cryptography"
        wire, logical = observed
        return f"{prefix}; signed wire perm={mode_field(wire)}, decoded perm={mode_field(logical)}"
    except Exception as error:
        return f"{prefix}; receiver index evidence unavailable ({type(error).__name__})"


class FilePermissionTests(DaemonTestCase):
    port_pairs = 6

    @requires_version("rustle", feature="metadata")
    def test_posix_acl_versions_survive_update_and_deletion(self):
        for mode in (0, 1, 2):
            with self.subTest(mode=mode):
                self.check_signed_versions(mode)

    def check_signed_versions(self, mode):
        # Keep the full POSIX assertion and report an unavailable
        # prerequisite when the Windows replacement test is not yet ported.
        import grp
        import pwd

        writer = self.start_node(f"acl-writer-{mode}", posix_fs_acl_mode=mode)
        reader = self.start_node(f"acl-reader-{mode}", command=self.peer_command, posix_fs_acl_mode=mode)
        share = writer.add("ab")
        joined = reader.add("ab", share["read_key"])
        reader.connect(joined["id"], writer)
        writer.connect(share["id"], reader)
        source, target = writer.share / "item", reader.share / "item"

        def entry():
            rows = data(writer, "SELECT entry FROM files WHERE folder=? AND path=?", (share["id"], b"item"))
            return decode(rows[0][0])[b"main"] if rows else {}

        for bits, payload in ((0o600, b"initial"), (0o640, b"replacement")):
            staging = writer.root / "staging"
            staging.write_bytes(payload)
            staging.chmod(bits)
            staging.rename(source)
            wait_for("peer to install signed file", 15, lambda: target.is_file() and target.read_bytes() == payload)
            self.assertEqual(S_IMODE(target.stat().st_mode), bits)
            status = source.stat()
            expected = [{b"type": 0, b"perm": bits, b"uid": status.st_uid, b"gid": status.st_gid,
                         b"un": os.fsencode(pwd.getpwuid(status.st_uid).pw_name),
                         b"gn": os.fsencode(grp.getgrgid(status.st_gid).gr_name)}] if mode else None
            self.assertEqual(entry().get(b"acl"), expected)
        source.unlink()
        wait_for("peer to remove file", 15, lambda: not target.exists())
        deleted = entry()
        self.assertEqual(deleted[b"state"], 2)
        self.assertEqual(deleted.get(b"acl"), expected)
        writer.stop()
        reader.stop()

    @requires_version("v2", feature="metadata", peer_fixture="Rustle zero-mode publisher")
    def test_received_zero_mode_remains_readable_and_archivable_after_restart(self):
        for share_format in ("ab", "def"):
            with self.subTest(format=share_format):
                self.check_permissions(share_format, self.command, 0o000, 0o400)

    @requires_version("v2", feature="metadata")
    def test_received_file_remains_readable_and_archivable_after_restart(self):
        for share_format in ("ab", "def"):
            with self.subTest(format=share_format):
                # A zero-mode source does not make every peer publish a zero-mode
                # record. Use explicit readable modes for peer interoperability.
                self.check_permissions(share_format, self.peer_cli_command, 0o644, 0o644, acl_mode=2)

    def check_permissions(self, share_format, owner_command, source_mode, expected_mode, *, acl_mode=0):
        owner = self.start_node(f"permission-owner-{share_format}", command=owner_command,
                                posix_fs_acl_mode=acl_mode)
        receiver = self.start_node(f"permission-receiver-{share_format}", posix_fs_acl_mode=acl_mode)
        source = owner.share / "file.dat"
        target = receiver.share / source.name
        created = owner.add(share_format)
        for directory in (owner.share, receiver.share):
            (directory / ".sync").mkdir(exist_ok=True)
            (directory / ".sync" / "StreamsList").write_bytes(b"user.fixture\n")
        # Publish only after applying the intended mode to the empty file.
        staged = owner.root / "empty-fixture"
        staged.touch()
        staged.chmod(source_mode)
        staged.rename(source)
        self.addCleanup(lambda: source.chmod(0o600) if source.exists() else None)

        joined = receiver.add(share_format, created["key"])
        receiver.connect(joined["id"], owner)
        wait_for("empty file to synchronize", 15, target.is_file)
        mode = S_IMODE(target.stat().st_mode)
        if mode != expected_mode:
            self.assertEqual(mode, expected_mode, installed_mode_details(
                receiver, joined["id"], created["key"], source, mode))
        self.assertEqual(target.read_bytes(), b"")
        route = f"folders/{joined['id']}"

        indexed = receiver.share / "indexed-before-restart"
        indexed.write_bytes(b"an unrelated local file")
        owner_copy = owner.share / indexed.name
        wait_for("local file to be indexed and synced before restart", 15,
                 lambda: owner_copy.is_file() and owner_copy.read_bytes() == b"an unrelated local file")

        receiver.stop()
        indexed.chmod(0)
        self.addCleanup(indexed.chmod, 0o600)
        receiver.start(10)
        receiver.http("POST", f"{route}/rescan")
        (receiver.share / "after-restart").write_bytes(b"receiver can still publish")
        wait_for("receiver scans another file after restart", 15,
                 lambda: any(item["path"] == "after-restart"
                             for item in receiver.http("GET", f"{route}/files")["files"]))
        self.assertEqual(S_IMODE(indexed.stat().st_mode), 0)
        self.assertEqual(owner_copy.read_bytes(), b"an unrelated local file")
        indexed.chmod(0o644)
        source.chmod(0o640)
        payload = b"replacement with preserved owner/group permissions" * 256
        source.write_bytes(payload)
        wait_for("replacement to synchronize after restart", 15,
                 lambda: target.is_file() and target.read_bytes() == payload)
        replacement_mode = S_IMODE(target.stat().st_mode)
        if replacement_mode != 0o640:
            self.assertEqual(replacement_mode, 0o640, installed_mode_details(
                receiver, joined["id"], created["key"], source, replacement_mode))

        def archived_bytes(reason, expected):
            records = receiver.http("GET", f"{route}/archive")["versions"]
            return any(record["reason"] == reason and
                       Path(record["archive_path"]).read_bytes() == expected
                       for record in records)

        self.assertTrue(archived_bytes("replace", b""))
        source.unlink()
        wait_for("remote delete to archive and remove active file", 15,
                 lambda: not target.exists() and archived_bytes("delete", payload))
        owner.stop()
        receiver.stop()

    @requires_version("v2", feature="metadata")
    def test_unreadable_source_is_not_published_when_target_cannot_read_it(self):
        for share_format in ("ab", "def"):
            with self.subTest(format=share_format):
                self.check_unreadable_source(share_format)

    def check_unreadable_source(self, share_format):
        owner = self.make_node(f"unreadable-source-{share_format}")
        private = owner.share / "not-readable"
        payload = b"local data must remain untouched"
        private.write_bytes(payload)
        private.chmod(0)
        self.addCleanup(private.chmod, 0o600)
        self.assertEqual(S_IMODE(private.stat().st_mode), 0)
        # Popen inherits the runner's credentials. A privileged runner can
        # still read mode-000 data; such a case cannot establish this contract.
        if not source_is_unreadable(private):
            self.skipTest(UNREADABLE_SOURCE_PRECONDITION)
        owner.start(wait_limit(10))
        receiver = self.start_node(f"unreadable-sink-{share_format}", command=self.peer_cli_command)
        created = owner.add(share_format)
        joined = receiver.add(share_format, created["key"])
        receiver.connect(joined["id"], owner)
        marker = owner.share / "marker"
        marker.write_bytes(b"scan completed")
        remote_marker = receiver.share / marker.name
        wait_for("target to publish other files", 15,
                 lambda: remote_marker.is_file() and remote_marker.read_bytes() == b"scan completed")
        route = f"folders/{created['id']}"
        remote_private = receiver.share / private.name

        def absent():
            owner.alive()
            receiver.alive()
            self.assertEqual(S_IMODE(private.stat().st_mode), 0)
            self.assertTrue(source_is_unreadable(private))
            self.assertFalse(remote_private.exists())
            files = owner.http("GET", f"{route}/files")["files"]
            self.assertFalse(any(item["path"] == private.name for item in files))

        observe_for("unreadable source stays absent despite active scanning",
                    quiet_window(3), absent)
        private.chmod(0o600)
        self.assertEqual(private.read_bytes(), payload)
        owner.http("POST", f"{route}/rescan")
        wait_for("restored readable source to publish", 15,
                 lambda: remote_private.is_file() and remote_private.read_bytes() == payload)
        files = owner.http("GET", f"{route}/files")["files"]
        self.assertTrue(any(item["path"] == private.name and item["size"] == len(payload)
                            for item in files))
        owner.stop()
        receiver.stop()
