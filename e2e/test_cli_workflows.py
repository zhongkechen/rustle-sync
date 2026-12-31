# SPDX-License-Identifier: MPL-2.0

"""Installed CLI commands exercising live shares and stopped-state import."""

from contextlib import closing
from hashlib import sha1, shake_256
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from cli_helpers import SNAPSHOT_CHANGED_ERRORS, cli_output, wait_for_cli_list
from client_adapters import cli_invocation
from client_adapters import LOOPBACK
from disk_contract import decode, encode
from fixtures import DaemonTestCase
from profiles import requires_version
from rustle_adapter import rustle_spec
from sync_scenarios import wait_for, write
from xattr_helpers import getxattr, listxattr, setxattr


# A fixed, synthetic A key and its corresponding share ID.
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


def stopped_partial_fixture(original, share, *, share_local_index):
    """Generate an A/B fixture with a final staged piece not yet in the bitmap."""
    stopped_share_fixture(original, share)
    db_path = original / "share.db"
    if share_local_index:
        db_path.unlink()
        db_path = share / ".sync" / "share.db"
        value = {b"device": b"Migration source", b"folders": [{
            b"fc": {b"db_locate_in_prefs_folder": 1, b"db_name": b"share.db"},
            b"folder_id": 11, b"key": {b"secret": MIGRATION_KEY},
            b"path": b"/old-share", b"ui_name": b"Imported share",
        }]}
        raw = encode(value)
        guard = sha1(raw).hexdigest().encode()
        (original / "sync.dat").write_bytes(b"d10:.fileguard40:" + guard + raw[1:])

    name = b"resume.dat"
    length = 32768
    payload = shake_256(b"offline Resilio stage").digest(2 * length + 23)
    pieces = b"".join(sha1(payload[i:i + length]).digest() for i in range(0, len(payload), length))
    digest = sha1(pieces).digest()

    def row(fields):
        raw = bytearray(b"1SFE\0")
        for tag, width, value in fields:
            if isinstance(value, bytes):
                raw.extend(bytes((1, tag)) + len(value).to_bytes(4, "little") + value)
            else:
                raw.extend(bytes((width.bit_length() + 1, tag)) + value.to_bytes(width, "little"))
        return bytes(raw)

    # Ed25519 over SHA-1 of the canonical A/B entry, signed offline using
    # the decoded fixture A key padded with twelve zero bytes.
    sig = bytes.fromhex("e86909b60811c5613897d07f6f6963e18420a16705db11bcbf8b7ba0fa461d211"
                        "bb1da03217411b6f70da94f902d1c4768cbdaeb071f9056d5a07ff39093fd08")
    fields = row([
        (2, 1, 1), (3, 8, 100), (4, 1, 1), (6, 8, len(payload)),
        (7, 0, digest), (8, 8, 3), (0x0A, 4, 0o644), (0x0B, 0, bytes(range(20))),
        (0x0D, 0, sig), (0x0E, 8, 2), (0x0F, 0, bytes((3, 0, 0, 0))),
        (0x15, 8, 100), (0x1D, 0, bytes.fromhex("7c103e32248fb8ad3153018c9674a8a430a214d8")),
        (0x1F, 8, 3), (0x20, 0, row([(1, 0, name)])), (0x32, 1, 1),
    ])
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS meta(hash BLOB PRIMARY KEY, data BLOB)")
        db.execute("INSERT INTO meta VALUES (?, ?)", (digest, encode({
            b"info": {b"pieces": pieces, b"length": len(payload), b"piece length": length},
        })))
    index_path = db_path.with_suffix(".files.db") if share_local_index else db_path
    with closing(sqlite3.connect(index_path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, data BLOB)")
        db.execute("INSERT INTO files VALUES (?, ?)", (name.decode(), fields))
    stage = share / ".sync" / (sha1(name + b"\0").hexdigest().upper() + ".!sync")
    stage.write_bytes(payload)
    return name.decode(), payload, stage


def serve_changing_snapshot_fixture():
    """Advertise a real signed root, then change one file before serving its tree."""
    from rustle_sync.__main__ import main
    from rustle_sync.peer import PeerSession

    ordinary = PeerSession.state
    marker = Path("snapshot-change")

    def state(self, channel_id, channel, message, record_size):
        ordinary(self, channel_id, channel, message, record_size)
        if message.get(b"m") != b"get_root" or not marker.exists():
            return
        action = marker.read_text()
        if action not in ("add", "delete"):
            return
        # This fixture intentionally violates the normal immutable state-channel
        # snapshot contract. Both generations come from real filesystem scans;
        # no signature or client verification is modified or mocked.
        with self.folder.lock:
            advertised = channel.tree.root
            root = Path(self.folder.config.path)
            if action == "add":
                (root / "new.txt").write_bytes(b"new")
            else:
                (root / "gone.txt").unlink()
            self.folder.scan()
            self.refresh_tree()
            channel.tree = self.tree
            if advertised == channel.tree.root:
                raise AssertionError("Fixture did not change the signed root")
            marker.write_text(f"changed-{action}")

    PeerSession.state = state
    main()


class CLIWorkflowTests(DaemonTestCase):
    port_pairs = 4  # Two importer directions, each with and without a source ID.

    def run_cli(self, *args, protected_keys=()):
        result = subprocess.run(cli_invocation(self.command, *map(str, args)), cwd=self.root,
                                capture_output=True, text=True, timeout=40)
        return cli_output(result, protected_keys=protected_keys)

    def poll_cli_list(self, peer, *, all_entries=False, protected_keys=()):
        # Construct a read-only command here. Generic run_cli (including
        # publish/delete) cannot opt into snapshot retries.
        args = (*peer, "list", *(("--all",) if all_entries else ()))
        result = subprocess.run(cli_invocation(self.command, *map(str, args)), cwd=self.root,
                                capture_output=True, text=True, timeout=40)
        return cli_output(result, polling=True, protected_keys=protected_keys)

    @requires_version("v2", feature="management")
    def test_serve_parallel_peer_limit_uses_cli_override_and_validates_range(self):
        def make_node(role, cli_limit):
            return self.command.make(
                role, self.root / role, *next(self.ports),
                config={"directory_root": str(self.root), "max_parallel_peers": 0},
                serve_args=("--max-parallel-peers", str(cli_limit)),
            )

        node = make_node("valid-limit", 4)
        self.addCleanup(self.stop_node, node)
        node.start(10)
        self.assertIsInstance(node.http("GET", "client"), dict)

        for limit in (0, 17):
            with self.subTest(limit=limit):
                invalid = make_node(f"invalid-limit-{limit}", limit)
                result = subprocess.run(
                    invalid.launch_command(), cwd=invalid.root, capture_output=True, text=True, timeout=8,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("max_parallel_peers must be an integer from 1 to 16", result.stderr)

    @requires_version("v2", feature="sync")
    def test_cli_publish_default_directory_preserves_source_basename(self):
        daemon = self.start_node("cli-default-directory", command=self.peer_command)
        owner = daemon.add("ab")
        key_file = self.root / "directory.key"
        key_file.write_text(owner["key"])
        key_file.chmod(0o600)
        peer = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file)

        source = self.root / "docs"
        source.mkdir()
        note = source / "note.txt"
        note.write_bytes(b"original directory content")
        self.run_cli(*peer, "publish", source.name)
        nested = daemon.share / "docs" / note.name
        root_note = daemon.share / note.name
        # Distinguish a wrongly flattened publication from a missing transfer.
        wait_for("published directory file", 15,
                 lambda: nested.is_file() or root_note.is_file())
        self.assertFalse(root_note.exists(), "Directory contents escaped to the share root")
        self.assertEqual(nested.read_bytes(), note.read_bytes())

        def root_file_visible(name):
            listing = self.poll_cli_list(peer,
                                         protected_keys=(owner["key"], owner["read_key"]))
            return any(line.split("\t", 1)[0] in (name, repr(name))
                       for line in listing.splitlines())

        # A same-named root file is unrelated to the default directory: neither
        # an ordinary publish nor an explicit --replace may clobber it.
        sentinel = b"unrelated root-level file"
        write(daemon, note.name, sentinel)
        wait_for_cli_list("unrelated root file indexed", 15, lambda: root_file_visible(note.name))
        other = self.root / "other-docs"
        other.mkdir()
        (other / note.name).write_bytes(b"independent directory")
        self.run_cli(*peer, "publish", other)
        other_remote = daemon.share / other.name / note.name
        wait_for("independent directory despite root name", 15,
                 lambda: other_remote.is_file() and other_remote.read_bytes() == b"independent directory")
        self.assertEqual(root_note.read_bytes(), sentinel)
        note.write_bytes(b"updated directory content")
        refused = subprocess.run(cli_invocation(self.command, *map(str, (
            *peer, "publish", source))), cwd=self.root, capture_output=True, text=True, timeout=40)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(nested.read_bytes(), b"original directory content")
        self.assertEqual(root_note.read_bytes(), sentinel)

        self.run_cli(*peer, "publish", source, "--replace")
        wait_for("replacement in the directory", 15,
                 lambda: nested.is_file() and nested.read_bytes() == note.read_bytes())
        self.assertEqual(root_note.read_bytes(), sentinel)

        # An empty directory is still a directory publication. Explicit
        # destination overrides and standalone file defaults remain unchanged.
        empty = self.root / "empty-dir"
        empty.mkdir()
        self.run_cli(*peer, "publish", empty)
        wait_for("empty directory publication", 15, (daemon.share / empty.name).is_dir)
        self.assertEqual(list((daemon.share / empty.name).iterdir()), [])
        self.run_cli(*peer, "publish", source, "--remote-path", "explicit/renamed")
        explicit = daemon.share / "explicit" / "renamed" / note.name
        wait_for("explicit directory destination", 15,
                 lambda: explicit.is_file() and explicit.read_bytes() == note.read_bytes())
        self.assertFalse((explicit.parent / source.name).exists())
        standalone = self.root / "standalone.dat"
        standalone.write_bytes(b"standalone file")
        self.run_cli(*peer, "publish", standalone)
        remote = daemon.share / standalone.name
        wait_for("standalone default destination", 15,
                 lambda: remote.is_file() and remote.read_bytes() == standalone.read_bytes())

        # Even --replace must reject a directory destination occupied by a
        # regular file instead of dropping its children into the share root.
        collision = self.root / "collision"
        collision.mkdir()
        (collision / "child.txt").write_bytes(b"must not be published")
        write(daemon, collision.name, sentinel)
        wait_for_cli_list("conflicting file indexed", 15, lambda: root_file_visible(collision.name))
        refused = subprocess.run(cli_invocation(self.command, *map(str, (
            *peer, "publish", collision, "--replace"))), cwd=self.root,
            capture_output=True, text=True, timeout=40)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual((daemon.share / collision.name).read_bytes(), sentinel)
        self.assertFalse((daemon.share / "child.txt").exists())
        self.assertEqual(root_note.read_bytes(), sentinel)

    @requires_version("v2", feature="sync")
    def test_direct_cli_generates_and_preserves_peer_id_file(self):
        daemon = self.start_node("cli-peer-id", command=self.peer_command)
        owner = daemon.add("ab")
        key_file = self.root / "peer-id.key"
        key_file.write_text(owner["read_key"])
        key_file.chmod(0o600)
        peer_id_file = self.root / "client.id"
        args = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file,
                "--peer-id-file", peer_id_file, "list")
        self.run_cli(*args)
        raw = peer_id_file.read_bytes()
        self.assertRegex(raw.strip(), rb"^20[0-9a-f]{38}$")
        self.run_cli(*args)
        self.assertEqual(peer_id_file.read_bytes(), raw)
        # Both historical raw and textual IDs are accepted without rewriting.
        identity = bytes([0xff]) + bytes(range(19))
        for stored in (identity, identity.hex().encode("ascii") + b"\n"):
            peer_id_file.write_bytes(stored)
            self.run_cli(*args)
            self.assertEqual(peer_id_file.read_bytes(), stored)

    @requires_version("v2", feature="sync", peer_fixture="changing signed snapshot sender")
    def test_cli_readiness_retries_only_changed_signed_snapshot(self):
        directory = str(Path(__file__).resolve().parent)
        bootstrap = (f"import sys; sys.path.insert(0, {directory!r}); "
                     "from test_cli_workflows import serve_changing_snapshot_fixture; "
                     "serve_changing_snapshot_fixture()")
        owner = self.make_node("changing-snapshot",
                               command=rustle_spec([sys.executable, "-c", bootstrap]))
        owner.start(10)
        (owner.share / "stable.txt").write_bytes(b"stable")
        (owner.share / "gone.txt").touch()
        share = owner.add("ab")
        key_file = self.root / "read.key"
        with open(key_file, "x", encoding="ascii",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
            out.write(share["read_key"])
        prefix = cli_invocation(self.command, "cli", "--peer",
                                f"{LOOPBACK}:{owner.peer_port}", "--key-file", str(key_file))
        protected = (share["key"], share["read_key"])

        def run(*args):
            return subprocess.run([*prefix, "list", *args], cwd=self.root,
                                  capture_output=True, text=True, timeout=40)

        initial = ("file\tlive\t'gone.txt'\t0\t0/0\n"
                   "file\tlive\t'stable.txt'\t6\t1/1\n")
        wait_for_cli_list("initial signed snapshot", 15,
                          lambda: cli_output(run("--all"), protected_keys=protected,
                                             polling=True) == initial)
        added = ("file\tlive\t'gone.txt'\t0\t0/0\n"
                 "file\tlive\t'new.txt'\t3\t1/1\n"
                 "file\tlive\t'stable.txt'\t6\t1/1\n")
        deleted = added.replace("file\tlive\t'gone.txt'", "file\tdeleted\t'gone.txt'")
        marker = owner.root / "snapshot-change"
        for action, expected in (("add", added), ("delete", deleted)):
            with self.subTest(action=action):
                marker.write_text(action)
                attempts = []

                def listed():
                    result = run("--all")
                    # Keep only the rejection shape (not keys or output).
                    attempts.append((result.returncode, bool(result.stdout),
                                     result.stderr.strip() in SNAPSHOT_CHANGED_ERRORS))
                    return cli_output(result, protected_keys=protected, polling=True) == expected

                wait_for_cli_list(f"verified snapshot after {action}", 15, listed)
                self.assertEqual(marker.read_text(), f"changed-{action}")
                self.assertEqual(attempts[0], (1, False, True))
                self.assertEqual(attempts[-1], (0, True, False))
                self.assertEqual(cli_output(run("--all"), protected_keys=protected), expected)

        self.assertEqual(cli_output(run(), protected_keys=protected),
                         "'new.txt'\t3\t1/1\n'stable.txt'\t6\t1/1\n")
        self.assertEqual((owner.share / "stable.txt").read_bytes(), b"stable")
        self.assertEqual((owner.share / "new.txt").read_bytes(), b"new")
        self.assertFalse((owner.share / "gone.txt").exists())

    @requires_version("v2", feature="sync")
    def test_cli_list_has_exact_rows_and_symlink_target(self):
        daemon = self.start_node("cli-list", command=self.peer_command)
        owner = daemon.add("ab")
        key_file = self.root / "读取.key"
        with open(key_file, "x", encoding="utf-8-sig", newline="",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
            out.write(owner["read_key"] + "\r\n")
        prefix = cli_invocation(self.command, "cli", "--peer",
                                f"{LOOPBACK}:{daemon.peer_port}", "--key-file", str(key_file))

        def listing(*args, polling=False):
            result = subprocess.run([*prefix, "list", *args], cwd=self.root,
                                    capture_output=True, encoding="utf-8", timeout=40,
                                    env={**os.environ, "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp437"})
            stdout = cli_output(result, polling=polling,
                                protected_keys=(owner["key"], owner["read_key"]))
            self.assertEqual(result.stderr, "")
            return stdout

        write(daemon, "a-z", b"one")
        write(daemon, "a/nested.txt", b"two")
        write(daemon, "empty.txt", b"")
        write(daemon, "gone.txt", b"")
        write(daemon, "note.txt", b"hello")
        write(daemon, "quote'\t.txt", b"x")
        write(daemon, "\u6587.txt", b"z")
        (daemon.share / "empty-dir").mkdir()
        (daemon.share / "alias").symlink_to("note.txt")

        # Readiness uses the public signed listing, independently of format.
        def all_live():
            rows = listing("--all", polling=True)
            return all(name in rows for name in (
                "a-z", "a/nested.txt", "empty.txt", "gone.txt", "note.txt",
                "alias", "empty-dir", "quote", ".txt"
            )) and ("\u6587.txt" in rows)

        wait_for_cli_list("all live entries indexed", 15, all_live)
        (daemon.share / "gone.txt").unlink()

        # A deleted row must still be visible with --all.
        wait_for_cli_list("deletion tombstone indexed", 15,
                          lambda: "gone.txt" not in listing(polling=True)
                          and "gone.txt" in listing("--all", polling=True))

        # Assert complete stdout, not matching a path anywhere in a line.
        # Tabs/quotes remain escaped; printable UTF-8 names stay readable.
        self.assertEqual(listing(), (
            "'a-z'\t3\t1/1\n"
            "'a/nested.txt'\t3\t1/1\n"
            "'empty.txt'\t0\t0/0\n"
            "'note.txt'\t5\t1/1\n"
            '"quote\'\\t.txt"\t1\t1/1\n'
            "'\u6587.txt'\t1\t1/1\n"
        ))
        self.assertEqual(listing("--all"), (
            "dir\tlive\t'a'\t0\t0/0\n"
            "file\tlive\t'a-z'\t3\t1/1\n"
            "file\tlive\t'a/nested.txt'\t3\t1/1\n"
            "symlink\tlive\t'alias'\t0\t0/0\t-> 'note.txt'\n"
            "dir\tlive\t'empty-dir'\t0\t0/0\n"
            "file\tlive\t'empty.txt'\t0\t0/0\n"
            "file\tdeleted\t'gone.txt'\t0\t0/0\n"
            "file\tlive\t'note.txt'\t5\t1/1\n"
            'file\tlive\t"quote\'\\t.txt"\t1\t1/1\n'
            "file\tlive\t'\u6587.txt'\t1\t1/1\n"
        ))
        self.assertTrue((daemon.share / "alias").is_symlink())
        self.assertEqual(os.readlink(daemon.share / "alias"), "note.txt")
        self.assertEqual((daemon.share / "note.txt").read_bytes(), b"hello")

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
        wait_for_cli_list("CLI list to show the published fixture", 15,
                          lambda: name in self.poll_cli_list(
                              peer, all_entries=True,
                              protected_keys=(owner["key"], owner["read_key"])))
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


    @requires_version("v2", feature="metadata")
    def test_cli_publish_directory_preserves_only_selected_extended_attributes(self):
        daemon = self.start_node("cli-attributes", command=self.peer_command)
        owner = daemon.add("ab")
        # The receiver accepts all user attributes, so absence of an unlisted
        # source attribute proves the publisher applied its own StreamsList.
        # Register the empty directory first (also required by original peers),
        # then prove the receiver has indexed the policy before publishing.
        (daemon.share / ".sync").mkdir(exist_ok=True)
        rules = daemon.share / ".sync" / "StreamsList"
        rules.write_text("user.*\n")
        policy_probe = daemon.share / "receiver-policy-probe.txt"
        policy_probe.write_bytes(b"receiver policy readiness")
        setxattr(policy_probe, "user.policy-probe", b"receiver policy active")
        source = self.root / "docs"
        (source / ".sync").mkdir(parents=True)
        (source / ".sync" / "StreamsList").write_text(
            "user.selected*\n!user.selected-excluded\n"
        )
        (source / "nested").mkdir()
        note = source / "nested" / "note.txt"
        note.write_bytes(b"file with attributes")
        setxattr(note, "user.selected", b"exact\x00attribute\xff")
        setxattr(note, "user.selected-excluded", b"excluded")
        setxattr(note, "user.private", b"unlisted")
        setxattr(note, "user.selected-empty", b"")
        (source / "alias").symlink_to("nested/note.txt")
        # Also make a rules file adjacent to the single-file source so the
        # standalone publish cannot accidentally inherit the directory policy.
        (note.parent / ".sync").mkdir()
        (note.parent / ".sync" / "StreamsList").write_text("user.*\n")
        key_file = self.root / "cli-attributes.key"
        key_file.write_text(owner["key"])
        key_file.chmod(0o600)
        peer = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file)
        daemon.control("share_rescan", id=owner["id"])
        wait_for_cli_list("receiver StreamsList policy to be indexed", 15,
                          lambda: "receiver-policy-probe.txt/user.policy-probe" in self.poll_cli_list(
                              peer, all_entries=True,
                              protected_keys=(owner["key"], owner["read_key"])))
        self.assertEqual(rules.read_text(), "user.*\n")
        self.run_cli(*peer, "publish", source, "--remote-path", "attrs")
        received = daemon.share / "attrs" / "nested" / "note.txt"
        wait_for("published file bytes", 15,
                 lambda: received.is_file() and received.read_bytes() == note.read_bytes())
        wait_for("selected attribute", 15,
                 lambda: "user.selected" in listxattr(received))
        self.assertEqual(getxattr(received, "user.selected"), b"exact\x00attribute\xff")
        self.assertNotIn("user.selected-excluded", listxattr(received))
        self.assertNotIn("user.private", listxattr(received))
        self.assertNotIn("user.selected-empty", listxattr(received))
        self.assertFalse((daemon.share / "attrs" / ".sync").exists())
        self.assertFalse((received.parent / ".sync").exists())
        alias = daemon.share / "attrs" / "alias"
        wait_for("published relative symlink", 15, alias.is_symlink)
        self.assertEqual(str(alias.readlink()), "nested/note.txt")
        listing = self.run_cli(*peer, "list", "--all")
        self.assertIn("attrs/nested/note.txt/user.selected", listing)
        self.assertNotIn("attrs/alias/user.selected", listing)
        self.assertNotIn("user.selected-excluded", listing)
        self.assertNotIn("user.private", listing)
        self.assertNotIn("user.selected-empty", listing)

        # Explicit replacement publishes a newer attribute version even when
        # the parent file's content is unchanged.
        setxattr(note, "user.selected", b"updated attribute")
        self.run_cli(*peer, "publish", source, "--remote-path", "attrs", "--replace")
        wait_for("updated selected attribute", 15,
                 lambda: received.is_file() and "user.selected" in listxattr(received)
                 and getxattr(received, "user.selected") == b"updated attribute")
        self.assertEqual(received.read_bytes(), note.read_bytes())

        # Direct single-file publication does not implicitly adopt a directory
        # StreamsList, matching the Python command's explicit semantics.
        self.run_cli(*peer, "publish", note, "--remote-path", "plain.txt")
        plain = daemon.share / "plain.txt"
        wait_for("single-file publication", 15,
                 lambda: plain.is_file() and plain.read_bytes() == note.read_bytes())
        self.assertNotIn("user.selected", listxattr(plain))
        self.assertEqual(policy_probe.read_bytes(), b"receiver policy readiness")
        self.assertEqual(getxattr(policy_probe, "user.policy-probe"), b"receiver policy active")

    @requires_version("v2", feature="sync")
    def test_cli_publish_never_transfers_managed_placeholders(self):
        self._exercise_cli_placeholder_publish(remote_suffix=False)

    @requires_version("rustle", feature="sync")
    def test_cli_publish_preserves_ordinary_rsls_remote_name(self):
        self._exercise_cli_placeholder_publish(remote_suffix=True)

    def _exercise_cli_placeholder_publish(self, *, remote_suffix):
        daemon = self.start_node("cli-placeholder-peer", command=self.peer_command)
        owner = daemon.add("ab")
        key_file = self.root / "placeholder.key"
        key_file.write_text(owner["key"])
        key_file.chmod(0o600)
        peer = ("cli", "--peer", f"{LOOPBACK}:{daemon.peer_port}", "--key-file", key_file)
        source = self.root / "docs"
        source.mkdir()
        marker = (b"Rustle Sync placeholder v1\nThe file is not on this device. "
                  b"Use Download in the Rustle Sync Web UI.\n" + b"a" * 64 + b"\n")
        managed = source / "missing.rsls"
        managed.write_bytes(marker)
        legacy = source / "old.rustlelink"
        legacy.write_bytes(marker)
        # Keep the ordinary source for an explicit renamed publication in
        # both tiers. Only the extension also offers its original name.
        ordinary = (source if remote_suffix else self.root) / "ordinary.rsls"
        ordinary.write_bytes(b"ordinary user file, not a managed placeholder")
        (source / "note.txt").write_bytes(b"keep this file")

        aliases = ("marker-copy-new", "marker-copy-old")
        for path, alias in zip((managed, legacy), aliases):
            with self.subTest(name=path.name):
                result = subprocess.run(cli_invocation(self.command, *map(str, (
                    *peer, "publish", path, "--remote-path", alias))), cwd=self.root,
                    capture_output=True, text=True, timeout=40)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Download the file before publishing its placeholder", result.stderr)
                self.assertFalse((daemon.share / alias).exists())
        self.run_cli(*peer, "publish", source, "--remote-path", "published")
        self.run_cli(*peer, "publish", ordinary, "--remote-path", "ordinary-copy")
        remote = daemon.share / "published"
        wait_for("ordinary publication", 15,
                 lambda: (remote / "note.txt").is_file()
                 and (not remote_suffix or (remote / ordinary.name).is_file())
                 and (daemon.share / "ordinary-copy").is_file())
        self.assertEqual((remote / "note.txt").read_bytes(), b"keep this file")
        if remote_suffix:
            self.assertEqual((remote / ordinary.name).read_bytes(), ordinary.read_bytes())
        self.assertEqual((daemon.share / "ordinary-copy").read_bytes(), ordinary.read_bytes())
        listing = self.run_cli(*peer, "list", "--all")
        for name in (managed.name, legacy.name, *aliases):
            self.assertNotIn(name, listing)
        self.assertFalse((remote / managed.name).exists())
        self.assertFalse((remote / legacy.name).exists())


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
        original = node.root / "old # % 雪"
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

    @requires_version("v3", feature="migration", peer_fixture="synthetic stopped D/E/F index")
    def test_migration_preserves_encrypted_selective_state(self):
        # Use a generated, signed stopped-state fixture, not an actual Resilio
        # snapshot. Signing happens outside the black-box runner.
        for kind in ("D", "E", "F"):
            with self.subTest(kind=kind):
                node = self.make_node("migrate-selective-" + kind)
                original = node.root / "old # % 雪"
                result = subprocess.run([sys.executable, str(Path(__file__).with_name("encrypted_migration_fixture.py"))],
                                        input=json.dumps({"original": str(original), "share": str(node.share),
                                                          "kind": kind}),
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, "Synthetic encrypted migration fixture generation failed")
                entries = json.loads(result.stdout)
                before = {path: path.read_bytes() for directory in (original, node.share)
                          for path in directory.rglob("*") if path.is_file()}
                args = ("migrate", original, node.state, "--map", f"/old-share={node.share}")
                preview = json.loads(self.run_cli(*args, "--dry-run"))
                self.assertEqual(list(node.state.iterdir()), [])
                for path, raw in before.items():
                    self.assertEqual(path.read_bytes(), raw)
                imported = json.loads(self.run_cli(*args))
                self.assertTrue(preview.pop("dry_run"))
                self.assertFalse(imported.pop("dry_run"))
                self.assertEqual(preview, imported)
                self.assertEqual(imported["folders"], 1)
                self.assertEqual(imported["indexed_files"], 1)
                self.assertEqual(imported["indexed_entries"], 1)
                self.assertEqual(imported["partial_files"], 1)
                self.assertEqual(imported["verified_pieces"], 1)
                self.assertEqual(imported["indexed_unhydrated_files"], 3)
                self.assertEqual(imported.get("selective_folders_need_review", 0), int(kind != "F"))
                self.assertEqual(imported.get("ciphertext_selective_folders_unsupported", 0), int(kind == "F"))
                self.assertEqual(imported.get("selective_pending_without_verified_pieces", 0), int(kind != "F"))
                self.assertEqual(imported.get("unverified_index_rows", 0), 0)
                self.assertEqual(imported.get("unavailable_or_changed_rows", 0), 0)
                for path, raw in before.items():
                    self.assertEqual(path.read_bytes(), raw)

                db_path = node.state / "rustle-sync.sqlite3"
                with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                    config, = db.execute("SELECT config FROM folders").fetchone()
                    config = json.loads(config)
                    expected = {"hydrated", "empty", "pending", "queued"} if kind != "F" else set()
                    self.assertEqual(set(config.get("selected", [])), {
                        entries[status]["path"].encode().hex() for status in expected
                    })
                    indexed = {path.decode(): decode(entry)[b"sig"].hex()
                               for path, entry in db.execute("SELECT path,entry FROM files")}
                    partial = {path.decode(): decode(entry)[b"sig"].hex()
                               for path, entry in db.execute("SELECT path,entry FROM partial_files")}
                    expected_index = {entry["wire"]: entry["sig"] for status, entry in entries.items()
                                      if status != "pending"}
                    self.assertEqual(indexed, expected_index)
                    self.assertEqual(partial, {entries["pending"]["wire"]: entries["pending"]["sig"]})
                    self.assertEqual(db.execute("SELECT piece,length FROM partial_stage_progress").fetchall(),
                                     [(0, 32768)])

                def check_mode():
                    folder, = node.http("GET", "folders")["folders"]
                    self.assertIs(folder["selectivesync"], kind != "F")
                    files = {entry["path"]: entry for entry in node.http(
                        "GET", f"folders/{folder['id']}/files")["files"]}
                    self.assertEqual(set(files), {entry["path"] for entry in entries.values()})
                    for status, entry in entries.items():
                        info = files[entry["path"]]
                        self.assertEqual(info["size"], entry["size"])
                        self.assertEqual(info["progress"], {"hydrated": 100, "empty": 100, "pending": 33,
                                                            "queued": 0, "placeholder": 0, "remote": 0}[status])
                        self.assertIs(info["selectedfordownload"], kind == "F" or status in expected)
                    for status in ("pending", "queued", "placeholder", "remote"):
                        self.assertFalse((node.share / entries[status]["path"]).exists())
                    for path, raw in before.items():
                        if path.parent == node.share:
                            self.assertEqual(path.read_bytes(), raw)

                for _ in range(2):
                    node.start(10)
                    try:
                        self.assertTrue(node.http("GET", "client")["paused"])
                        check_mode()
                    finally:
                        node.stop()

    @requires_version("v2", feature="migration")
    def test_migration_preserves_explicit_discovery_preferences(self):
        cases = (
            ("startup", {}, {"use_tracker": True, "use_relay_server": True}, (True, True)),
            ("stopped", {b"folder_defaults.use_tracker": 1, b"folder_defaults.use_relay": 1},
             {}, (True, True)),
            ("omitted", {}, {}, (False, False)),
            ("override", {b"folder_defaults.use_tracker": 1, b"folder_defaults.use_relay": 0},
             {"use_tracker": False, "use_relay_server": True}, (False, True)),
        )
        for name, saved, startup, expected in cases:
            with self.subTest(name=name):
                node = self.make_node(name)
                original = node.root / "old"
                stopped_share_fixture(original, node.share)
                state = {b"device": b"Migration source", b"folders": [{
                    b"fc": {b"db_name": b"share.db"}, b"folder_id": 11,
                    b"key": {b"secret": MIGRATION_KEY}, b"path": b"/old-share",
                    b"ui_name": b"Imported share", b"sett": saved,
                }]}
                raw = encode(state)
                (original / "sync.dat").write_bytes(
                    b"d10:.fileguard40:" + sha1(raw).hexdigest().encode() + raw[1:])
                config = node.root / "原始配置.json"
                config.write_bytes(("\ufeff// 原始配置\r\n" + json.dumps(
                    {"shared_folders": [{"dir": "/old-share", **startup}]}, ensure_ascii=False
                )).encode("utf-8"))
                args = ("migrate", original, node.state, "--map",
                        f"/old-share={node.share}", "--config", config)
                source = original / "sync.dat"
                original_bytes = source.read_bytes()
                if name == "stopped":
                    state[b"folders"][0][b"sett"] = {b"folder_defaults.use_tracker": b"invalid"}
                    malformed = encode(state)
                    source.write_bytes(b"d10:.fileguard40:" + sha1(malformed).hexdigest().encode()
                                       + malformed[1:])
                    for extra in (("--dry-run",), ()):
                        failed = subprocess.run(
                            cli_invocation(self.command, *map(str, (*args, *extra))),
                            cwd=self.root, capture_output=True, text=True, timeout=40)
                        self.assertNotEqual(failed.returncode, 0)
                        self.assertIn("Folder 11: invalid discovery preference folder_defaults.use_tracker",
                                      failed.stderr)
                        self.assertFalse((node.state / "rustle-sync.sqlite3").exists())
                    source.write_bytes(original_bytes)
                preview = json.loads(self.run_cli(*args, "--dry-run"))
                self.assertFalse((node.state / "rustle-sync.sqlite3").exists())
                imported = json.loads(self.run_cli(*args))
                self.assertTrue(preview.pop("dry_run"))
                self.assertFalse(imported.pop("dry_run"))
                self.assertEqual(preview, imported)
                self.assertEqual(source.read_bytes(), original_bytes)
                for _ in range(2):
                    node.start(10)
                    try:
                        self.assertTrue(node.http("GET", "client")["paused"])
                        folder, = node.http("GET", "folders")["folders"]
                        prefs = node.http("GET", f"folders/{folder['id']}/prefs")
                        self.assertIs(prefs["usetracker"], expected[0])
                        self.assertIs(prefs["relay"], expected[1])
                    finally:
                        node.stop()

    @requires_version("v2", feature="migration")
    def test_migrate_resilio_stage_finishes_offline_with_stale_piece_bitmap(self):
        for share_local_index in (False, True):
            with self.subTest(share_local_index=share_local_index):
                node = self.make_node("share-index" if share_local_index else "state-index")
                original = node.root / "old"
                name, payload, stage = stopped_partial_fixture(
                    original, node.share, share_local_index=share_local_index)
                before = {path: path.read_bytes() for directory in (original, node.share)
                          for path in directory.rglob("*") if path.is_file()}
                command = ("migrate", original, node.state, "--map", f"/old-share={node.share}")
                # Corrupt one marked and one unmarked piece. Neither is
                # reusable; only the marked piece counts as a rejection.
                damaged = bytearray(payload)
                damaged[0] ^= 1
                damaged[-1] ^= 1
                stage.write_bytes(damaged)
                negative = json.loads(self.run_cli(*command, "--dry-run"))
                self.assertEqual(negative["verified_pieces"], 1)
                self.assertEqual(negative["rejected_pieces"], 1)
                self.assertEqual(negative.get("recovered_unmarked_pieces", 0), 0)
                self.assertEqual(stage.read_bytes(), damaged)
                self.assertEqual(list(node.state.iterdir()), [])
                stage.write_bytes(payload)

                preview = json.loads(self.run_cli(*command, "--dry-run"))
                self.assertEqual(list(node.state.iterdir()), [])
                report = json.loads(self.run_cli(*command))
                for result in (preview, report):
                    self.assertEqual(result["verified_pieces"], 3)
                    self.assertEqual(result["recovered_unmarked_pieces"], 1)
                for path, raw in before.items():
                    self.assertEqual(path.read_bytes(), raw)
                self.assertFalse((node.state / "pieces").exists())
                self.assertFalse((node.share / ".sync" / "Parts").exists())
                db_path = node.state / "rustle-sync.sqlite3"
                with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                    (folder, indexed_path, raw_entry), = db.execute("SELECT folder,path,entry FROM partial_files")
                    self.assertEqual(indexed_path, name.encode())
                    self.assertEqual(
                        db.execute("SELECT folder,path,signature,piece,length FROM partial_stage_progress ORDER BY piece").fetchall(),
                        [(folder, indexed_path, decode(raw_entry)[b"sig"], piece, size)
                         for piece, size in enumerate((32768, 32768, 23))],
                    )

                target = node.share / name
                self.assertFalse(target.exists())
                try:
                    node.start(10)
                    self.assertTrue(node.http("GET", "client")["paused"])
                    self.assertFalse(node.http("PATCH", "client", {"paused": False})["paused"])
                    # No source daemon was started. Completing proves there
                    # was no opportunity to fetch a missing piece over the wire.
                    wait_for("fully staged file to install and retire its stage without a peer", 15,
                             lambda: target.is_file() and not stage.exists())
                    self.assertEqual(target.read_bytes(), payload)
                    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                        self.assertEqual(db.execute("SELECT piece FROM partial_stage_progress").fetchall(), [])
                finally:
                    node.stop()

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
                else:
                    self.assertTrue(peer_id.startswith("20"))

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
