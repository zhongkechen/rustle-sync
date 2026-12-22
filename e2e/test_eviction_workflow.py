# SPDX-License-Identifier: MPL-2.0

"""Observable local eviction semantics for writable shares."""

from fixtures import DaemonTestCase
from http_helpers import legacy_session
from profiles import requires_version
from sync_scenarios import wait_for, write


class SelectiveEvictionTests(DaemonTestCase):
    @requires_version("v3", feature="selective-sync")
    def test_enabling_selective_sync_preserves_existing_files_after_restart(self):
        target = self.start_node("selective-target")
        peer = self.start_node("selective-peer", command=self.peer_command)
        owner = peer.add("ab")
        replica = target.add("ab", owner["read_key"])
        target.connect(replica["id"], peer)
        route = f"folders/{replica['id']}"

        def payload(name, expected):
            path = target.share / name
            return path.is_file() and path.read_bytes() == expected

        def files():
            return {item["path"]: item for item in target.http("GET", f"{route}/files")["files"]}

        def assert_selected():
            first = files()["nested/first"]
            self.assertTrue(first["selectedfordownload"])
            self.assertEqual(first["progress"], 100)

        write(peer, "nested/first", b"first")
        wait_for("existing file downloaded in full sync mode", 20,
                 lambda: payload("nested/first", b"first"))
        assert_selected()
        _, legacy = legacy_session(target)
        status, _ = legacy("setselectivesync", folderid=replica["id"],
                           selectivesync="true", clearfoldercontents="false")
        self.assertEqual(status, 200)
        self.assertTrue(target.http("GET", route)["selectivesync"])
        self.assertTrue(payload("nested/first", b"first"))
        assert_selected()

        target.stop()
        target.start(10)
        self.assertTrue(target.http("GET", route)["selectivesync"])
        assert_selected()
        write(peer, "nested/second", b"second")
        write(peer, "nested/first", b"updated")
        wait_for("new file indexed and existing file updated", 20,
                 lambda: "nested/second" in files() and payload("nested/first", b"updated"))
        assert_selected()
        second = files()["nested/second"]
        self.assertFalse(second["selectedfordownload"])
        self.assertEqual(second["progress"], 0)
        self.assertFalse((target.share / "nested/second").exists())

    @requires_version("v3", feature="selective-sync")
    def test_writable_local_eviction_keeps_peer_files_after_restart(self):
        target = self.start_node("eviction-target")
        peer = self.start_node("eviction-peer", command=self.peer_command)
        owner = peer.add("ab")
        replica = target.add("ab", owner["key"])
        target.connect(replica["id"], peer)
        route = f"folders/{replica['id']}"
        payloads = {"nested/first.txt": b"first file", "nested/second.txt": b"second file"}

        def has_file(node, name, content):
            try:
                return (node.share / name).read_bytes() == content
            except FileNotFoundError:
                return False

        def wait_for_payloads():
            wait_for("all files available on target", 20,
                     lambda: all(has_file(target, n, b) for n, b in payloads.items()))

        def assert_local_only_eviction(stage):
            # A new publication from the evicting node is a synchronization
            # barrier, not just a sleep while waiting for a deletion.
            barrier = f"barrier-{stage}.txt"
            content = stage.encode()
            write(target, barrier, content)
            wait_for(f"peer sees publication after {stage}", 20,
                     lambda: has_file(peer, barrier, content))
            listed = {item["path"]: item for item in target.http("GET", f"{route}/files")["files"]}
            for name, data in payloads.items():
                self.assertFalse((target.share / name).exists(), name)
                self.assertFalse(listed[name]["selectedfordownload"], name)
                self.assertEqual((peer.share / name).read_bytes(), data, name)
            return listed

        for name, data in payloads.items():
            write(peer, name, data)
        wait_for_payloads()
        _, legacy = legacy_session(target)
        status, _ = legacy("setselectivesync", folderid=replica["id"],
                           selectivesync="true", clearfoldercontents="true")
        self.assertEqual(status, 200)
        files = assert_local_only_eviction("bulk-clear")
        first, second = payloads
        target.http("PATCH", f"{route}/files/{files[first]['id']}", {"download": True})

        def check_only_first_selected():
            wait_for("only the selected nested file", 20,
                     lambda: has_file(target, first, payloads[first]))
            listed = {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}
            self.assertTrue(listed[first]["selectedfordownload"])
            self.assertFalse(listed[second]["selectedfordownload"])
            self.assertFalse((target.share / second).exists())
            for name, data in payloads.items():
                self.assertEqual((peer.share / name).read_bytes(), data)

        check_only_first_selected()
        target.stop()
        target.start(10)
        self.assertTrue(target.http("GET", route)["selectivesync"])
        check_only_first_selected()
        file_route = f"{route}/files/{files[first]['id']}"
        wait_for("selected file reported as complete", 20,
                 lambda: target.http("GET", file_route)["progress"] == 100)
        # The mutation response reports the state after the eviction.
        evicted = target.http("PATCH", file_route, {"download": False})
        self.assertFalse(evicted["selectedfordownload"])
        self.assertEqual(evicted["progress"], 0)
        self.assertEqual(evicted, target.http("GET", file_route))
        assert_local_only_eviction("single-file-clear")

        target.stop()
        target.start(10)
        self.assertTrue(target.http("GET", route)["selectivesync"])
        files = assert_local_only_eviction("restart")
        for name in payloads:
            target.http("PATCH", f"{route}/files/{files[name]['id']}", {"download": True})
        wait_for_payloads()

        # A selected parent must still honor a more specific child exclusion.
        files = {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}
        target.http("PATCH", f"{route}/files/{files['nested']['id']}", {"download": True})
        target.http("PATCH", f"{route}/files/{files[second]['id']}", {"download": False})
        check_only_first_selected()
