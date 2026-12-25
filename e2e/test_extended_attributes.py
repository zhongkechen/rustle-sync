# SPDX-License-Identifier: MPL-2.0
"""Canonical extended attributes and local-copy safety."""

import errno
from hashlib import sha1
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from disk_contract import data, decode

from compat import allocate_ports
from sync_scenarios import wait_for


from fixtures import DaemonTestCase
from profiles import requires_version
from xattr_helpers import getxattr, listxattr, removexattr, setxattr


def records(node, folder_id):
    return [(path, entry, decode(stamp) if stamp is not None else None)
            for path, entry, stamp in data(
                node, "SELECT path, entry, stamp FROM files WHERE folder=?", (folder_id,))]


def exercise(target_command, fmt):
    with TemporaryDirectory(prefix="rustle-xattr-restart-") as tmp:
        node = target_command.make("xattr", Path(tmp) / "node", *allocate_ports(2))
        name = "user.rustle-restart"
        value = b"portable extended attribute"
        try:
            node.start(10)
            folder_id = node.add(fmt)["id"]
            route = f"folders/{folder_id}/rescan"
            (node.share / ".sync").mkdir(exist_ok=True)
            (node.share / ".sync" / "StreamsList").write_text(name + "\n")
            parent = node.share / "parent"
            parent.write_bytes(b"file remains unchanged")
            setxattr(parent, name, value)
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
            for i in range(2):
                node.stop()

                node.start(10)
                scan_with_probe(i)
                assert attribute_row() == (before_path, before_entry, expected), (
                    f"{fmt}: restarting the daemon changed an unchanged attribute record"
                )

            node.stop()
            removexattr(parent, name)

            node.start(10)
            scan_with_probe(2)

            def deleted():
                path, entry, stamp = attribute_row()
                return path == before_path and decode(entry)[b"main"][b"state"] == 2 and stamp is None

            wait_for("signed attribute deletion after restarting the daemon", 15, deleted)
            assert parent.read_bytes() == b"file remains unchanged"
        finally:
            node.stop()


def exercise_remount(command):
    with TemporaryDirectory(prefix="rustle-xattr-remount-") as tmp:
        node = command.make("xattr", Path(tmp) / "node", *allocate_ports(2))
        name = "user.rustle-restart"
        try:
            node.start(10)
            folder_id = node.add("ab")["id"]
            route = f"folders/{folder_id}"
            (node.share / ".sync").mkdir(exist_ok=True)
            (node.share / ".sync" / "StreamsList").write_text(name + "\n")
            parent = node.share / "parent"
            parent.write_bytes(b"original file")
            setxattr(parent, name, b"original attribute")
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
            assert getxattr(parent, name) == b"original attribute"
        finally:
            node.stop()


def exercise_local_copy(target_command, peer_command, *, remount):
    """Preserve remote bytes and attributes when only local observations are lost."""
    with TemporaryDirectory(prefix="rustle-attribute-copy-") as tmp:
        peer_port, http_port, other_peer, other_http = allocate_ports(4)
        writer = target_command.make("writer", Path(tmp) / "writer", peer_port, http_port)
        reader = peer_command.make("reader", Path(tmp) / "reader", other_peer, other_http)
        name = "user.fixture"
        value = b"keep this attribute"
        payload = b"file with metadata"

        def enable(root):
            (root / ".sync").mkdir(parents=True, exist_ok=True)
            (root / ".sync" / "StreamsList").write_text(name + "\n")

        def complete(path):
            return (path.is_file() and path.read_bytes() == payload and name in listxattr(path)
                    and getxattr(path, name) == value)

        try:
            writer.start(10)
            reader.start(10)
            enable(writer.share)
            owner = writer.add("ab")
            route = f"folders/{owner['id']}"
            if not remount:
                writer.http("PATCH", route, {"synclevel": 1})
            joined = reader.add("ab", owner["read_key"])
            enable(reader.share)
            # Establish both routes before publishing the fixture. The
            # recovery assertions start only after this initial seed arrives.
            reader.connect(joined["id"], writer)
            writer.connect(owner["id"], reader)
            source = writer.share / "one"
            replica = reader.share / "one"
            if remount:
                (writer.share / "empty").touch()
                wait_for("empty file", 15, (reader.share / "empty").is_file)
            # Publish the file and its xattr together; a watcher must not
            # advertise an intermediate, content-only version.
            staged = writer.root / "staged-attribute"
            staged.write_bytes(payload)
            setxattr(staged, name, value)
            staged.rename(source)
            wait_for("initial signed attribute", 15, lambda: complete(replica))
            reader.stop()
            if remount:
                writer.http("PATCH", route, {"synclevel": 0})
            writer.stop()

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

class ExtendedAttributeTests(DaemonTestCase):
    @requires_version("v2", feature="metadata")
    def test_ab_attribute_fingerprint_and_signed_deletion(self):
        exercise(self.command, "ab")

    @requires_version("v2", feature="metadata")
    def test_def_attribute_fingerprint_and_signed_deletion(self):
        exercise(self.command, "def")

    @requires_version("v2", feature="metadata")
    def test_remount_keeps_signed_attribute_history(self):
        exercise_remount(self.command)

    @requires_version("v3", feature="metadata")
    def test_selective_local_copy_recovers_attributes(self):
        exercise_local_copy(self.command, self.peer_command, remount=False)

    @requires_version("v2", feature="metadata")
    def test_remount_local_copy_recovers_attributes(self):
        exercise_local_copy(self.command, self.peer_command, remount=True)

    @requires_version("v2", feature="metadata")
    def test_oversized_extended_attribute_does_not_block_sync(self):
        with TemporaryDirectory(prefix="rustle-xattr-oversized-") as tmp:
            peer_port, http_port, other_peer, other_http = allocate_ports(4)
            writer = self.command.make("writer", Path(tmp) / "writer", peer_port, http_port)
            reader = self.peer_command.make("reader", Path(tmp) / "reader", other_peer, other_http)
            if sys.platform == "darwin":
                small_attrs = {
                    "com.apple.metadata:_kMDItemUserTags": b"bplist00\xa1\x01_\x10\x05Green\x08\x0a\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12",
                    "com.apple.FinderInfo": b"TEXTttxt" + b"\x00" * 24,
                }
                large_name = "com.apple.ResourceFork"
            else:
                small_attrs = {"user.rustle-small": b"small-xattr-value"}
                large_name = "user.rustle-oversized"
            streams_list = "\n".join([*small_attrs.keys(), large_name]) + "\n"
            payload = b"file carrying bounded and oversized xattrs"
            sibling_payload = b"unrelated sibling must still sync"
            oversized = b"R" * (65536 + 4096)

            def enable(root):
                (root / ".sync").mkdir(parents=True, exist_ok=True)
                (root / ".sync" / "StreamsList").write_text(streams_list)

            try:
                writer.start(10)
                reader.start(10)
                enable(writer.share)
                owner = writer.add("ab")
                joined = reader.add("ab", owner["read_key"])
                enable(reader.share)
                reader.connect(joined["id"], writer)
                writer.connect(owner["id"], reader)

                staged = writer.root / "staged-oversized"
                staged.write_bytes(payload)
                for attr_name, attr_value in small_attrs.items():
                    setxattr(staged, attr_name, attr_value)
                wrote_oversized = False
                try:
                    setxattr(staged, large_name, oversized)
                    wrote_oversized = True
                except OSError as error:
                    if sys.platform == "darwin" or error.errno not in (
                        errno.ENOSPC, errno.E2BIG, errno.EOPNOTSUPP,
                    ):
                        raise
                staged.rename(writer.share / "tagged.bin")
                (writer.share / "sibling.txt").write_bytes(sibling_payload)
                writer.http("POST", f"folders/{owner['id']}/rescan")

                replica = reader.share / "tagged.bin"
                sibling_replica = reader.share / "sibling.txt"

                def synced():
                    if not replica.is_file() or replica.read_bytes() != payload:
                        return False
                    if not sibling_replica.is_file() or sibling_replica.read_bytes() != sibling_payload:
                        return False
                    names = set(listxattr(replica))
                    return all(
                        name in names and getxattr(replica, name) == val
                        for name, val in small_attrs.items()
                    )

                wait_for("small xattrs and sibling file synced", 20, synced)
                assert large_name not in listxattr(replica)
                if wrote_oversized:
                    assert getxattr(writer.share / "tagged.bin", large_name) == oversized
            finally:
                reader.stop()
                writer.stop()
