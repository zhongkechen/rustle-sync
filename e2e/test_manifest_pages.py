# SPDX-License-Identifier: MPL-2.0

"""Large signed manifest compatibility and persisted selective-sync indexes."""

from pathlib import Path
from contextlib import contextmanager
from ipaddress import ip_address
import sqlite3
import sys

from disk_contract import data, decode, verify_ab_history
from fixtures import DaemonTestCase
from client_adapters import LOOPBACK
from http_helpers import legacy_session
from rustle_adapter import rustle_spec
from profiles import requires_version
from sync_scenarios import wait_for


def serve_fixture():
    from rustle_sync.__main__ import main
    from rustle_sync.peer import PeerSession

    ordinary = PeerSession.state

    def state(self, chan, channel, message, record_size):
        kind = message[b"m"]
        if kind not in (b"get_files", b"get_files_next"):
            return ordinary(self, chan, channel, message, record_size)
        if kind == b"get_files":
            channel.files = self.tree.query(message[b"paths"])
            channel.offset = 0
        limit = int(Path("page-size").read_text())
        page = channel.files[channel.offset:channel.offset + limit]
        channel.offset += len(page)
        more = len(channel.files) - channel.offset
        self.tunnel.message(chan, {b"m": b"files", b"files": page, b"more": more})
        with Path("pages-sent").open("a") as handle:
            print(kind.decode(), len(page), more, file=handle)

    PeerSession.state = state  # Only the sender's batching differs.
    main()


def create_share(owner):
    paths = {f"bulk/entry-{i:04d}": f"manifest fixture {i}".encode() for i in range(514)}
    owner.start(10)
    share = owner.add("ab")
    (owner.share / "bulk").mkdir()
    for path, payload in paths.items():
        (owner.share / path).write_bytes(payload)
    return share["read_key"], paths


def start_selective(receiver, owner, read_key):
    receiver.start(10)
    fid = receiver.add("ab", read_key)["id"]
    receiver.http("PATCH", f"folders/{fid}", {"synclevel": 1})
    receiver.connect(fid, owner)
    return fid


def saved_index(receiver, fid, *, timeout=5):
    return data(receiver, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,),
                timeout=timeout)


def poll_index(receiver, fid):
    # A running target may be committing the index. Let wait_for retry
    # within its deadline. A busy index is distinct from an empty index.
    try:
        return saved_index(receiver, fid, timeout=0)
    except sqlite3.OperationalError as error:
        code = getattr(error, "sqlite_errorcode", None)
        if code is not None:
            if code & 0xff not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
        elif str(error) not in ("database is locked", "database table is locked"):
            raise
        return None


def manifest_index_ready(receiver, fid, expected_count):
    rows = poll_index(receiver, fid)
    return rows is not None and len(rows) == expected_count


def signed_history_matches(node, fid, expected):
    rows = poll_index(node, fid)
    if rows is None:
        return False
    return {path.decode(): decode(entry)[b"main"][b"state"] for path, entry in rows} == expected


def manifest_download_summary(receiver, fid, paths):
    """Read only the target at timeout; do not change the acceptance check."""
    counts = {"exact": 0, "missing": 0, "different": 0, "unreadable": 0}
    for path, payload in paths.items():
        try:
            if not (receiver.share / path).is_file():
                counts["missing"] += 1
            elif (receiver.share / path).read_bytes() == payload:
                counts["exact"] += 1
            else:
                counts["different"] += 1
        except OSError:
            counts["unreadable"] += 1
    try:
        rows = receiver.http("GET", f"folders/{fid}/files")["files"]
        wanted = [row for row in rows if row.get("path") in paths]
        counts["indexed"] = len(wanted)
        counts["partial"] = sum(0 < row.get("progress", 0) < 100 for row in wanted)
        counts["reported_complete"] = sum(row.get("progress") == 100 for row in wanted)
        counts["synclevel"] = receiver.http("GET", f"folders/{fid}").get("synclevel")
    except (OSError, RuntimeError, KeyError, TypeError, ValueError) as exc:
        # Keep the original timeout even if management is unresponsive.
        counts["target_api"] = type(exc).__name__
    return counts


class ManifestPageTests(DaemonTestCase):
    port_pairs = 4

    @requires_version("v2", feature="sync", peer_fixture="read-only directory wire client")
    def test_directory_query_budget_and_manifest_path_limits(self):
        # Real target daemon, disposable read-only wire client. Native peers
        # need not expose a directory query API or internal storage.
        from rustle_sync.client import Client
        from rustle_sync.protocol import open_share, transport

        owner = self.start_node("wide-directory")
        dirs = [f"dir-{i:04d}" for i in range(1001)]
        for directory in dirs:
            (owner.share / directory).mkdir()
        expected = set(dirs)
        # Place holes before and between populated paths. One path alone
        # exceeds the residual budget, exercising nonzero continuation.
        counts = {dirs[1]: 300, dirs[998]: 1100, dirs[999]: 1}
        for directory, count in counts.items():
            for i in range(count):
                name = f"{directory}/file-{i:04d}"
                (owner.share / name).touch()
                expected.add(name)
        share = owner.add("ab")
        read_key = share["read_key"]
        wait_for("wide directory snapshot", 35,
                 lambda: manifest_index_ready(owner, share["id"], len(expected)))
        paths = [f"/{directory}/".encode() for directory in dirs]

        @contextmanager
        def connection():
            address = ip_address(LOOPBACK)
            with transport(address, owner.peer_port) as wire:
                tunnel, channel, verifier, root = open_share(
                    wire, address, owner.peer_port, read_key.encode(),
                )
                yield tunnel, channel

        with connection() as (tunnel, channel):
            def nodes(requests):
                tunnel.message(channel, {b"m": b"get_nodes", b"paths": requests})
                return tunnel.expect(channel, b"nodes")[b"nodes"]

            small = nodes(paths[:4])
            self.assertEqual(set(small), set(paths[:4]))
            self.assertEqual(len(small[paths[1]][b"children"]), 300)
            self.assertEqual(small[paths[1]][b"more"], 0)

            seen = {path: set() for path in paths[:1000]}
            pending = paths[:1000]
            for _ in range(3):
                response = nodes(pending)
                self.assertEqual(set(response), {
                    q[b"path"] if isinstance(q, dict) else q for q in pending
                })
                returned = sum(len(node[b"children"]) for node in response.values())
                self.assertLessEqual(returned, 1000)
                if len(pending) == 1000:
                    self.assertEqual(returned, 1000)
                following = []
                for path, node in response.items():
                    children = set(node[b"children"])
                    self.assertEqual(node[b"offset"], len(seen[path]))
                    self.assertFalse(children & seen[path])
                    seen[path].update(children)
                    self.assertEqual(len(seen[path]) + node[b"more"],
                                     counts.get(path[1:-1].decode(), 0))
                    if node[b"more"]:
                        self.assertTrue(children)
                        following.append({b"path": path, b"from": len(seen[path])})
                if not following:
                    break
                pending = following
            else:
                self.fail("Directory continuation did not finish")
            for path, children in seen.items():
                count = counts.get(path[1:-1].decode(), 0)
                self.assertEqual(children, {f"file-{i:04d}".encode() for i in range(count)})

            # A fully consumed directory and both endpoints of the offset
            # limit must return empty children without changing the offset.
            for offset in (300, 256 * 4096):
                node = nodes([{b"path": paths[1], b"from": offset}])[paths[1]]
                self.assertEqual((node[b"offset"], node[b"more"], node[b"children"]),
                                 (offset, 0, {}))

            # Complete two manifest cursors without losing empty directories
            # or duplicating entries at the 1,000-path boundary.
            fetched = set()
            for batch in (paths[:1000], paths[1000:]):
                tunnel.message(channel, {b"m": b"get_files", b"paths": batch})
                remaining = sum(1 + counts.get(path[1:-1].decode(), 0) for path in batch)
                while remaining:
                    page = tunnel.expect(channel, b"files")
                    entries = {b"/".join(entry[b"main"][b"path"]).decode()
                               for entry in page[b"files"]}
                    self.assertEqual(len(entries), min(256, remaining))
                    self.assertEqual(len(page[b"files"]), len(entries))
                    self.assertFalse(entries & fetched)
                    fetched.update(entries)
                    remaining -= len(entries)
                    self.assertEqual(page[b"more"], remaining)
                    if remaining:
                        tunnel.message(channel, {b"m": b"get_files_next"})
            self.assertEqual(fetched, expected)
            tunnel.message(channel, {b"m": b"get_files", b"paths": []})
            empty = tunnel.expect(channel, b"files")
            self.assertEqual((empty[b"files"], empty[b"more"]), ([], 0))

        for kind, queries in (
            (b"get_nodes", paths),
            (b"get_files", paths),
            (b"get_nodes", []),
            (b"get_nodes", [paths[0], paths[0]]),
            (b"get_nodes", [123]),
            (b"get_files", [123]),
            (b"get_nodes", 123),
            (b"get_files", 123),
            (b"get_nodes", [{b"path": paths[1], b"from": b"1"}]),
            (b"get_nodes", [{b"path": paths[1], b"from": -1}]),
            (b"get_nodes", [{b"path": paths[1], b"from": 256 * 4096 + 1}]),
        ):
            with self.subTest(kind=kind, count=len(queries) if isinstance(queries, list) else "not-list"):
                with connection() as (tunnel, channel):
                    tunnel.message(channel, {b"m": kind, b"paths": queries})
                    with self.assertRaises((EOFError, ConnectionError, ValueError)):
                        tunnel.expect(channel, b"nodes" if kind == b"get_nodes" else b"files")

        # Exercise the real Python listing client, not just manually batched
        # requests. Every signed file and empty directory must be returned.
        client = Client(LOOPBACK, owner.peer_port, read_key)
        listing = client.list_entries()
        self.assertEqual({entry.path for entry in listing}, expected)
        self.assertEqual(len(listing), len(expected))

    @requires_version("v2", feature="sync", peer_fixture="read-only directory wire client")
    def test_interleaved_state_channels_keep_independent_manifest_snapshots(self):
        from rustle_sync.manifest import node_children
        from rustle_sync.protocol import StandardKey, open_share, open_state, transport
        from rustle_sync.tree import Tree

        owner = self.start_node("channel-snapshots")
        expected_a = {f"f{i:03d}".encode(): 1 for i in range(257)}
        for name in expected_a:
            (owner.share / name.decode()).write_bytes(b"a")
        share = owner.add("ab")
        route = f"folders/{share['id']}"
        wait_for("initial signed manifest", 35,
                 lambda: manifest_index_ready(owner, share["id"], len(expected_a)))
        key = StandardKey(share["read_key"])
        address = ip_address(LOOPBACK)
        with transport(address, owner.peer_port) as wire:
            tunnel, a, verifier_a, root_a = open_share(
                wire, address, owner.peer_port, share["read_key"].encode())

            def available(channel):
                tunnel.message(channel, {b"m": b"get_have_pieces", b"prev_hash": bytes(20)})
                response = tunnel.expect(channel, b"have_pieces")
                return response[b"hash"], response[b"bitlist"]

            def start_page(channel, expected):
                tunnel.message(channel, {b"m": b"get_files", b"paths": [b"/"]})
                page = tunnel.expect(channel, b"files")
                self.assertEqual(len(page[b"files"]), 256)
                self.assertEqual(page[b"more"], len(expected) - 256)
                return page[b"files"]

            def finish_page(channel, entries, expected, verifier, root, availability, children):
                tunnel.message(channel, {b"m": b"get_files_next"})
                page = tunnel.expect(channel, b"files")
                self.assertEqual(len(page[b"files"]), len(expected) - 256)
                self.assertEqual(page[b"more"], 0)
                combined = entries + page[b"files"]
                tree = Tree({tuple(e[b"main"][b"path"]): e for e in combined})
                self.assertEqual(len(combined), len(tree.entries))
                self.assertEqual({path[0]: entry[b"main"][b"size"]
                                  for path, entry in tree.entries.items()}, expected)
                tree.verify(verifier, root)
                self.assertEqual(tree.availability(), availability)
                self.assertEqual(tree.children[()], children)

            children_a = node_children(tunnel, a, (), root_a)
            have_a = available(a)
            self.assertEqual(set(children_a), set(expected_a))
            page_a = start_page(a, expected_a)

            # Update the last (not yet returned) entry, add a distinct entry
            # to change the availability bitlist, and wait for publication.
            (owner.share / "f256").write_bytes(b"changed")
            (owner.share / "f257").write_bytes(b"new")
            owner.control("share_rescan", id=share["id"])
            expected_b = {**expected_a, b"f256": 7, b"f257": 3}

            def updated():
                rows = owner.http("GET", route + "/files")["files"]
                return {row["path"].encode(): row["size"] for row in rows} == expected_b

            wait_for("new signed snapshot indexed", 35, updated)
            b, verifier_b, root_b = open_state(
                tunnel, verifier_a.public_bytes_raw(), key.password,
                verify_public=key.verify_public)
            self.assertNotEqual(root_a, root_b)
            children_b = node_children(tunnel, b, (), root_b)
            have_b = available(b)
            self.assertEqual(set(children_b), set(expected_b))
            self.assertNotEqual(have_a, have_b)
            page_b = start_page(b, expected_b)

            # Revisit A after B has opened and has its own active cursor.
            # All three views must still match A's original signed root.
            self.assertEqual(node_children(tunnel, a, (), root_a), children_a)
            self.assertEqual(available(a), have_a)
            finish_page(a, page_a, expected_a, verifier_a, root_a, have_a, children_a)
            self.assertEqual(node_children(tunnel, b, (), root_b), children_b)
            self.assertEqual(available(b), have_b)
            finish_page(b, page_b, expected_b, verifier_b, root_b, have_b, children_b)
            tunnel.mux(4, a)
            tunnel.mux(4, b)

    @requires_version("v3", feature="selective-sync")
    def test_large_standard_share_index_from_peer(self):
        owner = self.make_node("owner", command=self.peer_command)
        read_key, paths = create_share(owner)
        receiver = self.make_node("receiver")
        fid = start_selective(receiver, owner, read_key)
        want = {*paths, "bulk"}

        def indexed():
            rows = poll_index(receiver, fid)
            return rows is not None and {raw.decode() for raw, _ in rows} == want

        wait_for("paged index from the selected peer", 25, indexed)
        self.assertFalse(any((receiver.share / path).is_file() for path in paths))

    @requires_version("v3", feature="selective-sync")
    def test_incremental_nested_manifest_preserves_selective_demand(self):
        owner = self.start_node("delta-owner", command=self.peer_command)
        share = owner.add("ab")
        (owner.share / "wide").mkdir()
        (owner.share / "nested").mkdir()
        wide = {f"wide/entry-{i:04d}" for i in range(1024)}
        for name in sorted(wide):
            (owner.share / name).write_bytes(b"unchanged")
        chosen, deleted, added = "nested/chosen", "nested/deleted", "nested/added"
        (owner.share / chosen).write_bytes(b"selected before update")
        (owner.share / deleted).write_bytes(b"unselected before deletion")
        target = self.make_node("delta-target")
        fid = start_selective(target, owner, share["read_key"])
        expected = dict.fromkeys(wide | {"wide", "nested", chosen, deleted}, 1)
        wait_for("complete initial signed manifest", 35,
                 lambda: signed_history_matches(target, fid, expected))
        _, legacy = legacy_session(target)
        status, _ = legacy("setfilemode", folderid=fid, path=chosen, selected=1)
        self.assertEqual(status, 200)
        destination = target.share / chosen
        wait_for("initial selective download", 25,
                 lambda: destination.is_file() and destination.read_bytes() == b"selected before update")

        changed = b"selected file changed after initial manifest"
        (owner.share / chosen).write_bytes(changed)
        (owner.share / deleted).unlink()
        (owner.share / added).write_bytes(b"unselected newly added file")
        expected[deleted] = 2
        expected[added] = 1
        wait_for("nested add, modification and deletion in signed manifest", 35,
                 lambda: signed_history_matches(target, fid, expected)
                 and destination.is_file() and destination.read_bytes() == changed)
        self.assertFalse((target.share / added).is_file())
        self.assertFalse(any((target.share / name).is_file() for name in wide))
        persisted = saved_index(target, fid)
        owner.stop()
        target.stop()
        target.start(10)
        self.assertEqual(saved_index(target, fid), persisted)
        self.assertEqual(destination.read_bytes(), changed)
        self.assertFalse((target.share / deleted).is_file())

    @requires_version("v3", feature="selective-sync", peer_fixture="signed-manifest page writer")
    def test_large_signed_manifest_pages(self):
        # Stock peers batch at 256; only this sender's test fixture forces wider pages.
        directory = str(Path(__file__).resolve().parent)
        bootstrap = (
            f"import sys; sys.path.insert(0, {directory!r}); "
            "from test_manifest_pages import serve_fixture; serve_fixture()"
        )
        owner = self.make_node("manifest-owner", command=rustle_spec([sys.executable, "-c", bootstrap]))
        read_key, paths = create_share(owner)
        sent = owner.root / "pages-sent"
        chosen = sorted(paths)[-1]
        expected_count = len(paths) + 1  # Include the signed directory entry.
        reference = None
        for limit in (256, 512, 513):
            (owner.root / "page-size").write_text(str(limit))
            sent.write_text("")
            if limit != 256:
                owner.start(10)
            receiver = self.make_node(f"receive-{limit}")
            fid = start_selective(receiver, owner, read_key)
            route = f"folders/{fid}"
            remaining = expected_count - limit
            first = f"get_files {limit} {remaining}"
            last = f"get_files_next {remaining % limit or limit} 0"

            wait_for(
                f"{limit}-entry signed page, continuation and complete index",
                25,
                lambda: ({first, last} <= set(sent.read_text().splitlines())
                         and manifest_index_ready(receiver, fid, expected_count)),
            )
            self.assertTrue(set(paths) <= {row["path"] for row in receiver.http("GET", route + "/files")["files"]})
            self.assertFalse(any((receiver.share / path).is_file() for path in paths))
            persisted = saved_index(receiver, fid)
            self.assertEqual({raw.decode() for raw, _ in persisted}, {*paths, "bulk"})
            if reference is None:
                reference = persisted
            self.assertEqual(persisted, reference)
            receiver.stop()
            # A fresh pull cannot mask failed persistence while the source is stopped.
            owner.stop()
            receiver.start(10)
            self.assertEqual(saved_index(receiver, fid), reference)
            self.assertTrue(set(paths) <= {row["path"] for row in receiver.http("GET", route + "/files")["files"]})
            if limit == 513:
                owner.start(10)
                _, legacy = legacy_session(receiver)
                status, _ = legacy("setfilemode", folderid=fid, path=chosen, selected=1)
                self.assertEqual(status, 200)
                destination = receiver.share / chosen
                wait_for("requested selective download", 25,
                         lambda: destination.is_file() and destination.read_bytes() == paths[chosen])
                self.assertFalse(any((receiver.share / path).is_file() for path in paths if path != chosen))
                receiver.http("PATCH", route, {"synclevel": 2})
                try:
                    wait_for("full manifest download", 60, lambda: all(
                        (receiver.share / path).is_file() and (receiver.share / path).read_bytes() == payload
                        for path, payload in paths.items()
                    ))
                except RuntimeError as error:
                    error.add_note(f"Target manifest download status: {manifest_download_summary(receiver, fid, paths)}")
                    raise
            receiver.stop()

    @requires_version("v3", feature="selective-sync")
    def test_tombstone_index_import_preserves_selective_state_after_restart(self):
        owner = self.make_node("history-owner", command=self.peer_command)
        owner.start(10)
        share = owner.add("ab")
        history = {f"removed-{i:04d}" for i in range(270)}
        # Include more than one Rust metadata batch, through either sender.
        live = {"keep": b"selectively downloaded", "other": b"still only a placeholder",
                **{f"retained-{i:04}": b"retained file" for i in range(130)}}
        for path in sorted(history):
            (owner.share / path).write_bytes(b"before deletion")
        for path, content in live.items():
            (owner.share / path).write_bytes(content)

        # Observe the live-to-deleted transition using a disposable target.
        # The cooperating publisher is never required to expose signed state.
        witness = self.make_node("history-witness")
        observed_share = start_selective(witness, owner, share["read_key"])
        want = dict.fromkeys(history | set(live), 1)
        wait_for("signed live history", 20,
                 lambda: signed_history_matches(witness, observed_share, want))
        for path in sorted(history):
            (owner.share / path).unlink()
            want[path] = 2
        wait_for("signed deletion history", 20,
                 lambda: signed_history_matches(witness, observed_share, want))
        witness.stop()

        receiver = self.make_node("history-receiver")
        receiver.start(10)
        fid = receiver.http("POST", "folders", {
            "path": str(receiver.share), "secret": share["read_key"], "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })["id"]
        route = f"folders/{fid}"
        receiver.http("PATCH", route + "/prefs", {"placeholders": True})
        receiver.connect(fid, owner)

        def indexed_with_responsive_management():
            self.assertTrue(receiver.http("GET", "client")["peerid"])
            self.assertIn("files", receiver.http("GET", route + "/files"))
            return (signed_history_matches(receiver, fid, want)
                    and {path.name for path in receiver.share.glob("*.rsls")}
                    == {f"{name}.rsls" for name in live})

        wait_for("full signed index and only live placeholders", 35,
                 indexed_with_responsive_management)
        self.assertTrue(set(live) <= {row["path"] for row in receiver.http("GET", route + "/files")["files"]})
        receiver.stop()
        owner.stop()
        expected = ({name.encode(): (1, len(content)) for name, content in live.items()}
                    | {name.encode(): (2, len(b"before deletion")) for name in history})
        before = verify_ab_history(receiver, fid, share["read_key"], expected)
        receiver.start(10)
        self.assertEqual(saved_index(receiver, fid), before)

        owner.start(10)
        _, legacy = legacy_session(receiver)
        status, _ = legacy("setfilemode", folderid=fid, path="keep", selected=1)
        self.assertEqual(status, 200)
        dest = receiver.share / "keep"
        wait_for("download live file after initial history import and restart", 25,
                 lambda: dest.is_file() and dest.read_bytes() == live["keep"])
        self.assertFalse((receiver.share / "other").exists())
        self.assertTrue((receiver.share / "other.rsls").is_file())
        self.assertFalse(any((receiver.share / path).exists() for path in history))
