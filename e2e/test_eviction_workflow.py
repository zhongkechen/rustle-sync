# SPDX-License-Identifier: MPL-2.0

"""Observable local eviction semantics for writable shares."""

from ipaddress import ip_address

from client_adapters import LOOPBACK
from fixtures import DaemonTestCase
from http_helpers import legacy_session
from profiles import requires_version
from sync_scenarios import wait_for, write


class SelectiveEvictionTests(DaemonTestCase):
    @requires_version("v3", feature="selective-sync")
    def test_selective_availability_changes_without_changing_signed_root(self):
        """Distinguish absent unselected content from an offline download request."""
        from rustle_sync.codec import sha
        from rustle_sync.peer import remote_tree
        from rustle_sync.protocol import open_share, transport

        target = self.start_node("availability-target")
        owner = self.start_node("availability-owner", command=self.peer_command)
        shared = owner.add("ab")
        name, payload = "wanted.txt", b"selection controls demand, not the signed version"
        write(owner, name, payload)
        joined = target.http("POST", "folders", {
            "path": str(target.share), "secret": shared["read_key"], "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        fid = joined["id"]
        route = f"folders/{fid}"
        target.connect(fid, owner)

        def row():
            return next((r for r in target.http("GET", route + "/files")["files"]
                         if r["path"] == name), None)

        wait_for("unselected file metadata", 20, row)
        file_route = f"{route}/files/{row()['id']}"
        owner.stop()

        def probe(previous=None):
            address = ip_address(LOOPBACK)
            key = shared["read_key"].encode()
            with transport(address, target.peer_port) as wire:
                tunnel, channel, verifier, root = open_share(wire, address, target.peer_port, key)
                tree = remote_tree(tunnel, channel, verifier, root)
                self.assertEqual(set(tree.entries), {(name.encode(),)})
                entry = tree.entries[(name.encode(),)]
                self.assertEqual(entry[b"main"][b"state"], 1)
                self.assertEqual(entry[b"main"][b"npieces"], 1)
                tunnel.message(channel, {b"m": b"get_have_pieces",
                                         b"prev_hash": previous if previous is not None else bytes(20)})
                reply = tunnel.expect(channel, b"have_pieces")
                tunnel.mux(4, channel)
                return root, entry, reply

        def assert_snapshot(expected, selected, installed, previous=None):
            root, entry, reply = probe(previous)
            self.assertEqual(root, signed_root)
            self.assertEqual(entry[b"main"], signed_main)
            self.assertEqual(entry[b"sig"], signature)
            self.assertEqual(reply[b"hash"], sha(root + bytes([expected])))
            self.assertEqual(reply[b"bitlist"], bytes([expected]))
            self.assertEqual(entry.get(b"have", 0), int(installed))
            self.assertEqual(row()["selectedfordownload"], selected)
            self.assertEqual(row()["progress"], 100 if installed else 0)
            if installed:
                self.assertEqual((target.share / name).read_bytes(), payload)
            else:
                self.assertFalse((target.share / name).exists())
            _, _, unchanged = probe(reply[b"hash"])
            self.assertEqual(unchanged[b"hash"], reply[b"hash"])
            self.assertNotIn(b"bitlist", unchanged)
            return reply[b"hash"]

        signed_root, first, _ = probe()
        signed_main, signature = first[b"main"], first[b"sig"]
        unselected = assert_snapshot(8, False, False)
        target.http("PATCH", file_route, {"download": True})
        waiting = assert_snapshot(2, True, False, previous=unselected)
        self.assertNotEqual(waiting, unselected)
        target.stop()
        target.start(10)
        self.assertEqual(assert_snapshot(2, True, False), waiting)
        target.http("PATCH", file_route, {"download": False})
        self.assertEqual(assert_snapshot(8, False, False, previous=waiting), unselected)
        target.stop()
        target.start(10)
        self.assertEqual(assert_snapshot(8, False, False), unselected)
        target.http("PATCH", file_route, {"download": True})
        self.assertEqual(assert_snapshot(2, True, False), waiting)

        owner.start(10)
        wait_for("selected file exactly downloaded", 20, lambda:
                 (target.share / name).is_file() and (target.share / name).read_bytes() == payload
                 and row()["progress"] == 100)
        complete = assert_snapshot(1, True, True, previous=waiting)
        self.assertNotEqual(complete, waiting)
        target.http("PATCH", file_route, {"download": False})
        self.assertEqual(assert_snapshot(8, False, False, previous=complete), unselected)
        self.assertEqual((owner.share / name).read_bytes(), payload)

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

    @requires_version("v3", feature="selective-sync")
    def test_directory_deselection_evicts_only_unchanged_downloaded_descendants(self):
        from disk_contract import data, decode

        target = self.start_node("directory-evict-target")
        peer = self.start_node("directory-evict-peer", command=self.peer_command)
        owner = peer.add("ab")
        replica = target.add("ab", owner["key"])
        fid = replica["id"]
        target.connect(fid, peer)
        route = f"folders/{fid}"
        contents = {"nested/first.txt": b"first", "nested/deep/second.txt": b"second",
                    "nested/ignored.txt": b"will be ignored before the second eviction",
                    "sibling/keep.txt": b"outside the requested directory"}

        def files():
            return {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}

        def matches(node, name, payload):
            path = node.share / name
            return path.is_file() and path.read_bytes() == payload

        def complete():
            rows = files()
            return all(name in rows and rows[name]["progress"] == 100
                       and matches(target, name, payload) for name, payload in contents.items())

        for name, payload in contents.items():
            write(peer, name, payload)
        wait_for("populated directory and sibling downloaded", 20, complete)
        _, legacy = legacy_session(target)
        status, _ = legacy("setselectivesync", folderid=fid,
                           selectivesync="true", clearfoldercontents="false")
        self.assertEqual(status, 200)
        rows = files()
        directory = f"{route}/files/{rows['nested']['id']}"
        for name in ("nested", *contents):
            target.http("PATCH", f"{route}/files/{rows[name]['id']}", {"download": True})

        def signature(name):
            [(entry, stamp)] = data(target, "SELECT entry, stamp FROM files WHERE folder=? AND path=?",
                                   (fid, name.encode()))
            decoded = decode(entry)
            self.assertEqual(decoded[b"main"][b"state"], 1)
            return decoded[b"sig"], stamp

        evicted = [name for name in contents if name.startswith("nested/")]
        original = {name: signature(name)[0] for name in evicted}
        target.http("PATCH", directory, {"download": False})

        def check_evicted():
            current = files()
            self.assertTrue((target.share / "nested/deep").is_dir())
            for name in evicted:
                self.assertFalse((target.share / name).exists(), name)
                self.assertFalse(current[name]["selectedfordownload"], name)
                self.assertEqual(current[name]["progress"], 0, name)
                self.assertEqual(signature(name), (original[name], None))
                self.assertTrue(matches(peer, name, contents[name]))
            self.assertTrue(matches(target, "sibling/keep.txt", contents["sibling/keep.txt"]))
            versions = target.http("GET", f"{route}/archive")["versions"]
            self.assertEqual(sorted(item["path"] for item in versions if item["reason"] == "evict"),
                             sorted(evicted))

        check_evicted()
        target.stop()
        target.start(10)
        write(target, "barrier-directory-eviction.txt", b"post-restart publication")
        wait_for("peer reconciles after local eviction", 20,
                 lambda: matches(peer, "barrier-directory-eviction.txt", b"post-restart publication"))
        check_evicted()

        target.http("PATCH", directory, {"download": True})
        wait_for("directory can be downloaded again", 20, complete)
        # An unobserved local edit must never be removed as an unchanged copy.
        target.http("PATCH", f"{route}/prefs", {"paused": True, "deletetotrash": False})
        write(target, evicted[0], b"unpublished local edit")
        write(target, ".sync/IgnoreList", b"ignored.txt\n")
        target.http("PATCH", directory, {"download": False})
        self.assertTrue(matches(target, evicted[0], b"unpublished local edit"))
        self.assertFalse((target.share / evicted[1]).exists())
        self.assertTrue(matches(target, "nested/ignored.txt", contents["nested/ignored.txt"]))
        self.assertTrue(matches(peer, evicted[0], contents[evicted[0]]))
        versions = target.http("GET", f"{route}/archive")["versions"]
        self.assertEqual(sorted(item["path"] for item in versions if item["reason"] == "evict"),
                         sorted(evicted))

    @requires_version("v3", feature="selective-sync")
    def test_explicit_selective_file_removal_publishes_tombstones(self):
        from contextlib import closing
        import sqlite3
        from disk_contract import decode

        target = self.start_node("remove-target")
        peer = self.start_node("remove-peer", command=self.peer_command)
        owner = peer.add("ab")
        replica = target.add("ab", owner["key"])
        target.connect(replica["id"], peer)
        route = f"folders/{replica['id']}"
        from client_adapters import AdapterHTTPError
        payloads = {"rest.txt": b"rest payload", "legacy.txt": b"legacy payload"}
        write(peer, "directory/keep.txt", b"keep me")
        for name, payload in payloads.items():
            write(peer, name, payload)
        # The keep-files transition selects files actually downloaded in full
        # sync, not files that arrive later. Stage the entire fixture before
        # switching modes so an independently delayed child stays opt-in only
        # in the separate selection-transition regression.
        full_payloads = {**payloads, "directory/keep.txt": b"keep me"}
        def full_fixture_ready():
            files = {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}
            return all(name in files and files[name]["progress"] == 100
                       and (target.share / name).is_file()
                       and (target.share / name).read_bytes() == payload
                       for name, payload in full_payloads.items())

        wait_for("full deletion fixture downloaded", 20, full_fixture_ready)
        _, legacy = legacy_session(target)
        status, _ = legacy("setselectivesync", folderid=replica["id"],
                           selectivesync="true", clearfoldercontents="false")
        self.assertEqual(status, 200)
        files = {row["path"]: row for row in target.http("GET", f"{route}/files")["files"]}
        for name, payload in full_payloads.items():
            self.assertEqual((target.share / name).read_bytes(), payload)
            self.assertTrue(files[name]["selectedfordownload"])
            self.assertEqual(files[name]["progress"], 100)
        for row in files.values():
            target.http("PATCH", f"{route}/files/{row['id']}", {"download": True})
        for name, body in (("directory", {"download": False, "remove": True}),
                           ("rest.txt", {"download": True, "remove": True}),
                           ("rest.txt", {"download": False, "remove": "true"})):
            with self.assertRaises(AdapterHTTPError) as error:
                target.http("PATCH", f"{route}/files/{files[name]['id']}", body)
            self.assertEqual(error.exception.status, 400)
        self.assertEqual((target.share / "directory/keep.txt").read_bytes(), b"keep me")
        self.assertEqual((target.share / "rest.txt").read_bytes(), payloads["rest.txt"])
        # An evicted file must not be treated as an observed local deletion.
        child_route = f"{route}/files/{files['directory/keep.txt']['id']}"
        evicted = target.http("PATCH", child_route, {"download": False})
        self.assertEqual(evicted["progress"], 0)
        with self.assertRaises(AdapterHTTPError) as error:
            target.http("PATCH", child_route, {"download": False, "remove": True})
        self.assertEqual(error.exception.status, 400)
        self.assertEqual((peer.share / "directory/keep.txt").read_bytes(), b"keep me")
        result = target.http("PATCH", f"{route}/files/{files['rest.txt']['id']}",
                             {"download": False, "remove": True})
        self.assertEqual(result, {"id": files["rest.txt"]["id"], "removed": True})
        status, _ = legacy("setfilemode", folderid=replica["id"], path="legacy.txt",
                           selected="false", removefromall="true")
        self.assertEqual(status, 200)
        with closing(sqlite3.connect((target.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            for name in payloads:
                [(entry, stamp)] = db.execute("SELECT entry, stamp FROM files WHERE folder=? AND path=?",
                                              (replica["id"], name.encode())).fetchall()
                self.assertEqual(decode(entry)[b"main"][b"state"], 2)
                self.assertIsNone(stamp)
        archive = target.http("GET", f"{route}/archive")["versions"]
        self.assertTrue(all(any(item["path"] == name and item["reason"] == "delete" for item in archive)
                            for name in payloads))
        wait_for("peer receives both explicit deletions", 20,
                 lambda: all(not (peer.share / name).exists() for name in payloads))
        target.stop()
        target.start(10)
        self.assertFalse(any(row["path"] in payloads for row in target.http("GET", f"{route}/files")["files"]))
        for name in payloads:
            self.assertFalse((target.share / name).exists())

    @requires_version("v3", feature="selective-sync")
    def test_read_only_selective_removal_is_rejected(self):
        from client_adapters import AdapterHTTPError
        target = self.start_node("reader-remove-target")
        peer = self.start_node("reader-remove-peer", command=self.peer_command)
        owner = peer.add("ab")
        replica = target.add("ab", owner["read_key"])
        target.connect(replica["id"], peer)
        route = f"folders/{replica['id']}"
        write(peer, "keep.txt", b"keep")
        wait_for("read-only file available", 20, lambda: (target.share / "keep.txt").is_file()
                 and (target.share / "keep.txt").read_bytes() == b"keep")
        _, legacy = legacy_session(target)
        status, _ = legacy("setselectivesync", folderid=replica["id"],
                           selectivesync="true", clearfoldercontents="false")
        self.assertEqual(status, 200)
        row = next(row for row in target.http("GET", f"{route}/files")["files"] if row["path"] == "keep.txt")
        file_route = f"{route}/files/{row['id']}"
        target.http("PATCH", file_route, {"download": True})
        with self.assertRaises(AdapterHTTPError) as error:
            target.http("PATCH", file_route, {"download": False, "remove": True})
        self.assertEqual(error.exception.status, 403)
        status, _ = legacy("setfilemode", folderid=replica["id"], path="keep.txt",
                           selected="false", removefromall="true")
        self.assertNotEqual(status, 200)
        self.assertTrue(target.http("GET", file_route)["selectedfordownload"])
        self.assertEqual((target.share / "keep.txt").read_bytes(), b"keep")
        self.assertEqual((peer.share / "keep.txt").read_bytes(), b"keep")
