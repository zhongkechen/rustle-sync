# SPDX-License-Identifier: MPL-2.0
"""Check local xattr observations and signed versions across daemon handoffs."""

import argparse
from hashlib import sha1
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rustle_sync.codec import decode

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for


def records(node, folder_id):
    path = node.state / "rustle-sync.sqlite3"
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        return [(path, entry, decode(stamp) if stamp is not None else None)
                for path, entry, stamp in db.execute(
                    "SELECT path, entry, stamp FROM files WHERE folder=?", (folder_id,))]


def exercise(first, second, fmt):
    with TemporaryDirectory(prefix="rustle-xattr-handoff-") as tmp:
        node = RustleAdapter(first, "xattr", Path(tmp) / "node", *allocate_ports(2))
        name = "user.rustle-handoff"
        value = b"portable extended attribute"
        try:
            node.start(10)
            folder_id = node.add(fmt)["id"]
            route = f"folders/{folder_id}/rescan"
            (node.share / ".sync").mkdir(exist_ok=True)
            (node.share / ".sync" / "StreamsList").write_text(name + "\n")
            parent = node.share / "parent"
            parent.write_bytes(b"file remains unchanged")
            os.setxattr(parent, name, value)
            status = parent.stat()
            expected = [b"xattr", status.st_dev, status.st_ino, sha1(value).digest()]

            def attribute_row():
                return next((row for row in records(node, folder_id)
                             if decode(row[1])[b"main"][b"type"] == 5), None)

            def scan_with_probe(i):
                probe = f"scan-probe-{i}"
                (node.share / probe).write_bytes(probe.encode())
                node.http("POST", route)
                wait_for("scan persisted the probe", 15, lambda: any(
                    row[2] and len(row[2]) == 5 and row[2][1] == (node.share / probe).stat().st_ino
                    for row in records(node, folder_id)))

            node.http("POST", route)
            wait_for("initial extended attribute", 15, attribute_row)
            before_path, before_entry, before_stamp = attribute_row()
            assert before_stamp == expected, f"{fmt}: writer used an incompatible fingerprint"
            for i, command in enumerate((second, first)):
                node.stop()
                node.command = command
                node.start(10)
                scan_with_probe(i)
                assert attribute_row() == (before_path, before_entry, expected), (
                    f"{fmt}: switching daemons changed an unchanged attribute record"
                )

            node.stop()
            os.removexattr(parent, name)
            node.command = second
            node.start(10)
            scan_with_probe(2)

            def deleted():
                path, entry, stamp = attribute_row()
                return path == before_path and decode(entry)[b"main"][b"state"] == 2 and stamp is None

            wait_for("signed attribute deletion after restarting the other daemon", 15, deleted)
            assert parent.read_bytes() == b"file remains unchanged"
        finally:
            node.stop()


def exercise_remount(command):
    with TemporaryDirectory(prefix="rustle-xattr-remount-") as tmp:
        node = RustleAdapter(command, "xattr", Path(tmp) / "node", *allocate_ports(2))
        name = "user.rustle-handoff"
        try:
            node.start(10)
            folder_id = node.add("ab")["id"]
            route = f"folders/{folder_id}"
            (node.share / ".sync").mkdir(exist_ok=True)
            (node.share / ".sync" / "StreamsList").write_text(name + "\n")
            parent = node.share / "parent"
            parent.write_bytes(b"original file")
            os.setxattr(parent, name, b"original attribute")
            attribute_path = b"parent/" + name.encode()

            def stored_attribute():
                return next((row for row in records(node, folder_id) if row[0] == attribute_path), None)

            wait_for("attribute on original root", 15, stored_attribute)
            _, signed_entry, stamp = stored_attribute()
            assert stamp is not None

            node.http("PATCH", route, {"synclevel": 0})
            new_root = node.root / "empty"
            (new_root / ".sync").mkdir(parents=True)
            # Keep xattr sync enabled; disabling streams would mask a false deletion.
            (new_root / ".sync" / "StreamsList").write_text(name + "\n")
            node.http("PATCH", route, {"path": str(new_root), "synclevel": 2})
            probe = new_root / "probe"
            probe.write_bytes(b"proves the new root was scanned")
            node.http("POST", route + "/rescan")
            wait_for("scan of new root", 15, lambda: any(
                row[0] == b"probe" for row in records(node, folder_id)
            ))
            assert stored_attribute() == (attribute_path, signed_entry, None), (
                "remount inferred a deletion from the old root's attribute fingerprint"
            )
            assert os.getxattr(parent, name) == b"original attribute"
        finally:
            node.stop()


def exercise_local_copy(first, second, *, remount):
    """Preserve remote bytes and attributes when only local observations are lost."""
    with TemporaryDirectory(prefix="rustle-attribute-copy-") as tmp:
        peer_port, http_port, other_peer, other_http = allocate_ports(4)
        writer = RustleAdapter(first, "writer", Path(tmp) / "writer", peer_port, http_port)
        reader = RustleAdapter(first, "reader", Path(tmp) / "reader", other_peer, other_http)
        name = "user.fixture"
        value = b"keep this attribute"
        payload = b"file with metadata"

        def enable(root):
            (root / ".sync").mkdir(parents=True, exist_ok=True)
            (root / ".sync" / "StreamsList").write_text(name + "\n")

        def complete(path):
            return (path.is_file() and path.read_bytes() == payload and name in os.listxattr(path)
                    and os.getxattr(path, name) == value)

        try:
            writer.start(10)
            reader.start(10)
            enable(writer.share)
            enable(reader.share)
            owner = writer.add("ab")
            route = f"folders/{owner['id']}"
            if not remount:
                writer.http("PATCH", route, {"synclevel": 1})
            joined = reader.add("ab", owner["read_key"])
            reader.connect(joined["id"], writer)
            source = writer.share / "one"
            replica = reader.share / "one"
            if remount:
                (writer.share / "empty").touch()
                wait_for("empty file", 15, (reader.share / "empty").is_file)
            source.write_bytes(payload)
            os.setxattr(source, name, value)
            wait_for("initial signed attribute", 15, lambda: complete(replica))
            reader.stop()
            if remount:
                writer.http("PATCH", route, {"synclevel": 0})
            writer.stop()
            writer.command = second
            writer.start(10)
            root = writer.share
            if remount:
                root = writer.root / "new"
                enable(root)
                writer.http("PATCH", route, {"path": str(root), "synclevel": 2})
            else:
                [item] = writer.http("GET", route + "/files")["files"]
                selection = route + "/files/" + item["id"]
                writer.http("PATCH", selection, {"download": False})
            assert not (root / "one").exists()
            (root / "probe").write_bytes(b"scan barrier")
            writer.http("POST", route + "/rescan")
            wait_for("new scan", 15, lambda: any(
                path == b"probe" for path, _, _ in records(writer, owner["id"])))
            progress = {f["path"]: f["progress"] for f in writer.http("GET", route + "/files")["files"]}
            assert progress["one"] == 0, "missing file advertised as available"
            if remount:
                assert progress["empty"] == 0
            local = {path: (decode(entry)[b"main"][b"state"], stamp)
                     for path, entry, stamp in records(writer, owner["id"])}
            assert local[b"one"] == local[b"one/user.fixture"] == (1, None)
            reader.start(10)
            wait_for("reader has synchronized", 15, (reader.share / "probe").is_file)
            assert complete(replica), "local operation deleted data on reader"
            if not remount:
                writer.http("PATCH", selection, {"download": True})
            writer.connect(owner["id"], reader)
            wait_for("same signed file and attribute restored", 15, lambda: complete(root / "one"))
            assert complete(replica)
        finally:
            reader.stop()
            writer.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--rust", required=True)
    args = parser.parse_args()
    python, rust = map(command_prefix, (args.python, args.rust))
    for first, second, direction in ((python, rust, "Python → Rust"), (rust, python, "Rust → Python")):
        for remount in (False, True):
            exercise_local_copy(first, second, remount=remount)
            print(f"{direction}: local copy restored with attributes (remount={remount})", flush=True)
    for fmt in ("ab", "def"):
        for first, second, direction in ((python, rust, "Python → Rust"), (rust, python, "Rust → Python")):
            exercise(first, second, fmt)
            print(f"{fmt} {direction}: unchanged entry and persisted deletion verified", flush=True)
    for label, command in (("Python", python), ("Rust", rust)):
        exercise_remount(command)
        print(f"{label}: remount retained signed xattr history without a false deletion", flush=True)


if __name__ == "__main__":
    main()
