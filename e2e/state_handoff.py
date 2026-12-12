# SPDX-License-Identifier: MPL-2.0

"""Acceptance test for a single data volume shared by two daemons.

Run with a Python daemon and a Rust daemon executable (shell-style commands).
This is separate from the peer protocol compatibility suite: the two
implementations take turns owning exactly the same persisted node.
"""

import argparse
from hashlib import shake_256
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def handoff(first, second, initial, fmt="ab"):
    with tempfile.TemporaryDirectory(prefix="rustle-state-handoff-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        node = RustleAdapter(first, initial, root / "handoff", a_peer, a_http)
        follower = RustleAdapter(first, "follower", root / "follower", b_peer, b_http)
        try:
            node.start(10)
            follower.start(10)
            identity = node.http("GET", "client")["peerid"]
            owner = node.add(fmt)
            key = owner["id"]
            joined = follower.add(fmt, owner["read_key"])
            follower.connect(joined["id"], node)
            source = node.share / "handoff.txt"
            target = follower.share / source.name
            source.write_bytes(b"before the handoff")
            wait_for("initial file", 15,
                     lambda: target.is_file() and target.read_bytes() == b"before the handoff")
            node.http("PATCH", "client", {"paused": True})

            first_command = node.command
            node.command = second
            blocked = subprocess.run(
                node.launch_command(),
                cwd=node.root, capture_output=True, timeout=8,
            )
            node.command = first_command
            require(blocked.returncode != 0 and b"already in use" in blocked.stderr.lower(),
                    "the second daemon must reject the occupied state directory")

            node.stop()
            node.command = second
            node.start(10)
            client = node.http("GET", "client")
            require((node.state / "rustle-sync.sqlite3").is_file()
                    and not (node.state / "state.json").exists(),
                    f"{initial}: handoff did not use just the Python state database")
            require(client["peerid"] == identity,
                    f"{initial}: first handoff allocated a different device ID")
            require(client["paused"], f"{initial}: first handoff lost paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: first handoff lost the existing share")
            node.http("PATCH", "client", {"paused": False})
            source.unlink()
            wait_for("deletion from replacement daemon", 15, lambda: not target.exists())

            node.stop()
            node.command = first
            node.start(10)
            client = node.http("GET", "client")
            require(client["peerid"] == identity and not client["paused"],
                    f"{initial}: return handoff lost identity or updated paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: return handoff lost the existing share")
            source.write_bytes(b"after returning")
            wait_for("new version after return handoff", 15,
                     lambda: target.is_file() and target.read_bytes() == b"after returning")
        finally:
            node.stop()
            follower.stop()


def reconnect_handoff(first, second, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-reconnect-handoff-") as directory:
        root = Path(directory)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        node = RustleAdapter(first, initial, root / "handoff", a_peer, a_http)
        follower = RustleAdapter(first, "follower", root / "follower", b_peer, b_http)
        try:
            node.start(10)
            follower.start(10)
            owner = node.add("ab")
            folder_id = owner["id"]
            route = f"folders/{folder_id}"
            joined = follower.add("ab", owner["read_key"])
            follower.connect(joined["id"], node)
            source = node.share / "original"
            target = follower.share / source.name
            source.write_bytes(b"keep this file")
            wait_for("original received", 15, lambda: target.is_file() and target.read_bytes() == source.read_bytes())

            def index_record():
                with sqlite3.connect(node.state / "rustle-sync.sqlite3") as db:
                    return db.execute(
                        "SELECT entry, stamp FROM files WHERE folder = ? AND path = ?",
                        (folder_id, b"original"),
                    ).fetchone()

            original, stamp = index_record()
            require(stamp is not None, "original was not indexed as materialized")
            follower.stop()
            node.http("PATCH", route, {"synclevel": 0})
            node.stop()
            node.command = second
            node.start(10)
            new_root = node.root / "new-root"
            new_root.mkdir()
            node.http("PATCH", route, {"path": str(new_root), "synclevel": 2})
            require(node.http("GET", route)["path"] == str(new_root), "lost the registered folder ID")
            require(index_record() == (original, None),
                    f"{initial}: reattaching must preserve signed history and clear its old fingerprint")
            follower.start(10)
            (new_root / "new-file").write_bytes(b"the new root is active")
            new_file = follower.share / "new-file"
            wait_for("new root published", 15,
                     lambda: new_file.is_file() and new_file.read_bytes() == b"the new root is active")
            require(index_record()[0] == original,
                    f"{initial}: the live peer exchanged a different signed entry")
            require(source.read_bytes() == target.read_bytes() == b"keep this file",
                    f"{initial}: reattaching deleted the original or its peer copy")

            node.stop()
            node.command = first
            node.start(10)
            (new_root / "after-restart").write_bytes(b"the replacement root persists")
            after_restart = follower.share / "after-restart"
            wait_for("round-trip published", 15,
                     lambda: after_restart.is_file() and after_restart.read_bytes() == b"the replacement root persists")
            require(index_record()[0] == original and target.read_bytes() == b"keep this file",
                    f"{initial}: the round trip lost signed history or deleted the peer copy")
        finally:
            node.stop()
            follower.stop()


def receiving_handoff(first, second, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-receiver-handoff-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        publisher = RustleAdapter(first, "publisher", root / "publisher", a_peer, a_http)
        receiver = RustleAdapter(first, initial, root / "handoff", b_peer, b_http)
        try:
            publisher.start(10)
            receiver.start(10)
            identity = receiver.http("GET", "client")["peerid"]
            owner = publisher.add("ab")
            share = receiver.add("ab", owner["read_key"])
            receiver.connect(share["id"], publisher)
            archive = f"folders/{share['id']}/archive"
            source = publisher.share / "receive.bin"
            target = receiver.share / source.name
            for content in (b"version one" * 8192, b"version two" * 8192):
                source.write_bytes(content)
                wait_for("receive before switching", 20,
                         lambda: target.is_file() and target.read_bytes() == content)
            versions = receiver.http("GET", archive)["versions"]
            require(len(versions) == 1, f"{initial}: initial archive was not recorded")
            first_archive = versions[0]["id"]
            receiver.stop()
            receiver.command = second
            receiver.start(10)
            require(receiver.http("GET", "client")["peerid"] == identity, "receive identity changed")
            require([v["id"] for v in receiver.http("GET", archive)["versions"]] == [first_archive],
                    f"{initial}: initial archive not visible to the replacement")
            content = b"version three" * 8192
            source.write_bytes(content)
            wait_for("receive after switching", 20,
                     lambda: target.is_file() and target.read_bytes() == content)
            ids = {v["id"] for v in receiver.http("GET", archive)["versions"]}
            require(len(ids) == 2 and first_archive in ids, "replacement archive was not recorded")
            receiver.stop()
            receiver.command = first
            receiver.start(10)
            require({v["id"] for v in receiver.http("GET", archive)["versions"]} == ids,
                    f"{initial}: replacement archive not visible after switching back")
        finally:
            receiver.stop()
            publisher.stop()


def resume_handoff(first, second, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-resume-handoff-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        sender = RustleAdapter(first, "sender", root / "sender", a_peer, a_http)
        receiver = RustleAdapter(first, initial, root / "handoff", b_peer, b_http)
        try:
            sender.start(10)
            receiver.start(10)
            receiver.http("PATCH", "client/settings", {"dlrate": 512})
            owned = sender.add("ab")
            followed = receiver.add("ab", owned["read_key"])
            name = "resume.bin"
            payload = shake_256(b"shared-volume resume").digest(4 * 1024 * 1024)
            (sender.share / name).write_bytes(payload)
            receiver.connect(followed["id"], sender)
            route = f"folders/{followed['id']}/files"

            def progress():
                files = receiver.http("GET", route)["files"]
                return next((entry["progress"] for entry in files if entry["path"] == name), 0)

            wait_for("partially downloaded file", 20, lambda: progress() >= 25)
            before = progress()
            require(before < 100, "fixture completed before stopping the receiver")
            sender.stop()
            receiver.stop()
            receiver.command = second
            receiver.start(10)
            after = progress()
            require(before <= after < 100, f"{initial}: lost verified pieces ({before}% to {after}%)")
            target = receiver.share / name
            require(not target.exists(), "incomplete file was installed")
            receiver.http("PATCH", "client/settings", {"dlrate": 0})
            sender.start(10)
            wait_for("complete file from the original publisher", 25,
                     lambda: target.is_file() and target.read_bytes() == payload)
        finally:
            receiver.stop()
            sender.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, help="Python implementation command")
    parser.add_argument("--rust", required=True, help="Rust implementation command")
    parser.add_argument("--reconnect-only", action="store_true")
    args = parser.parse_args()
    commands = list(map(command_prefix, (args.python, args.rust)))
    reconnect_handoff(*commands, initial="Python to Rust")
    reconnect_handoff(*reversed(commands), initial="Rust to Python")
    if args.reconnect_only:
        return
    for fmt in ("ab", "gh", "def"):
        handoff(*commands, initial=f"Python {fmt}", fmt=fmt)
        handoff(*reversed(commands), initial=f"Rust {fmt}", fmt=fmt)
    receiving_handoff(*commands, initial="Python receiver")
    receiving_handoff(*reversed(commands), initial="Rust receiver")
    resume_handoff(*commands, initial="Python resume")
    resume_handoff(*reversed(commands), initial="Rust resume")


if __name__ == "__main__":
    main()
