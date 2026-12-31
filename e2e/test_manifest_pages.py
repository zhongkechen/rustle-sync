# SPDX-License-Identifier: MPL-2.0

"""Large signed manifest compatibility and persisted selective-sync indexes."""

from pathlib import Path
import sqlite3
import sys

from disk_contract import data, decode, verify_ab_history
from fixtures import DaemonTestCase
from http_helpers import legacy_session
from manifest_wire_peer import exchange
from rustle_adapter import rustle_spec
from profiles import requires_version
from sync_scenarios import wait_for, write


def serve_fixture():
    from rustle_sync.__main__ import main
    from rustle_sync import peer
    from rustle_sync.peer import PeerSession

    ordinary = PeerSession.state

    def state(self, chan, channel, message, record_size):
        kind = message[b"m"]
        if kind not in (b"get_files", b"get_files_next"):
            return ordinary(self, chan, channel, message, record_size)
        if kind == b"get_files":
            channel.manifest = (channel.tree or self.tree).manifest_cursor(message[b"paths"])
        limit = int(Path("page-size").read_text())
        page = channel.manifest.page(limit) if channel.manifest is not None else []
        more = channel.manifest.remaining if channel.manifest is not None else 0
        if not more:
            channel.manifest = None
        self.tunnel.message(chan, {b"m": b"files", b"files": page, b"more": more})
        with Path("pages-sent").open("a") as handle:
            print(kind.decode(), len(page), more, file=handle)

    def passive_poll(session):
        # The dedicated fixture supplies signed pages when queried, but must
        # not proactively offer them before the receiver exercises its pull.
        # Leave the ordinary incoming receive/upload loop active and don't
        # mark this deliberately skipped reconcile as successful.
        session.reconcile_deferred = True
        return False

    PeerSession.state = state
    peer.reconcile = passive_poll
    main()


def create_share(owner, *, wait_complete=False):
    paths = {f"bulk/entry-{i:04d}": f"manifest fixture {i}".encode() for i in range(514)}
    owner.start(10)
    share = owner.add("ab")
    (owner.share / "bulk").mkdir()
    for path, payload in paths.items():
        (owner.share / path).write_bytes(payload)
    if wait_complete:
        # The dedicated sender is a Rustle fixture; verify that its scanner
        # has signed the entire directory before opening a target session.
        # Otherwise the first root could contain a partial manifest and a
        # later incremental fetch would correctly have different page sizes.
        expected = dict.fromkeys((*paths, "bulk"), 1)
        wait_for("complete source signed manifest", 25,
                 lambda: signed_history_matches(owner, share["id"], expected))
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

    @requires_version("v3", feature="selective-sync")
    def test_selective_same_root_uses_availability_without_refetch(self):
        # Only target-side diagnostics and state are asserted; the assisting
        # owner can be any compatible client, including the native reference.
        owner = self.start_node("availability-owner", command=self.peer_command)
        target = self.start_node("availability-target", serve_args=("--verbose",))
        share = owner.add("ab")
        files = {"wanted.txt": b"selected later", "other.txt": b"stay unselected"}
        for name, payload in files.items():
            write(owner, name, payload)
        fid = target.http("POST", "folders", {
            "path": str(target.share), "secret": share["read_key"], "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })["id"]
        route = f"folders/{fid}"
        target.connect(fid, owner)
        wait_for("signed selective index", 25,
                 lambda: signed_history_matches(target, fid, dict.fromkeys(files, 1)))
        self.assertFalse(any((target.share / name).exists() for name in files))
        target.stop()
        def signed_rows():
            return {path: (decode(entry)[b"main"], decode(entry)[b"sig"])
                    for path, entry in saved_index(target, fid)}
        before = signed_rows()
        offset = target.log.stat().st_size
        target.start(10)

        def reconciles():
            with target.log.open("rb") as log:
                log.seek(offset)
                return [line for line in log.read().decode(errors="replace").splitlines()
                        if "Peer reconcile:" in line and "root_match=true" in line]

        wait_for("same-root compact availability", 30, lambda: any(
            "mode=availability fetched=0" in line for line in reconciles()))
        wait_for("settled same-root idle reconciliation", 30, lambda: any(
            "mode=idle fetched=0" in line for line in reconciles()))
        self.assertEqual(signed_rows(), before)
        self.assertFalse(any((target.share / name).exists() for name in files))
        wanted = next(row for row in target.http("GET", route + "/files")["files"]
                      if row["path"] == "wanted.txt")
        target.http("PATCH", f"{route}/files/{wanted['id']}", {"download": True})
        dest = target.share / "wanted.txt"
        wait_for("new selection without a different root", 25,
                 lambda: dest.is_file() and dest.read_bytes() == files["wanted.txt"])
        self.assertEqual(signed_rows(), before)
        self.assertFalse((target.share / "other.txt").exists())
        self.assertTrue(reconciles())
        self.assertTrue(all("fetched=0" in line for line in reconciles()))
        # A changed signed root still requires normal authenticated metadata.
        write(owner, "new.txt", b"new version")
        wait_for("new signed entry", 25, lambda: signed_history_matches(
            target, fid, dict.fromkeys((*files, "new.txt"), 1)))
        self.assertFalse((target.share / "new.txt").exists())

    @requires_version("v2", feature="sync", peer_fixture="read-only directory wire client")
    def test_directory_query_budget_and_manifest_path_limits(self):
        # Real target daemon, disposable read-only wire client. Native peers
        # need not expose a directory query API or internal storage.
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
        self.assertIs(exchange("directory_queries", port=owner.peer_port, read_key=read_key,
                               dirs=dirs, counts=counts, expected=sorted(expected)), True)

    @requires_version("v2", feature="sync", peer_fixture="read-only directory wire client")
    def test_interleaved_state_channels_keep_independent_manifest_snapshots(self):
        owner = self.start_node("channel-snapshots")
        expected_a = {f"f{i:03d}".encode(): 1 for i in range(257)}
        for name in expected_a:
            (owner.share / name.decode()).write_bytes(b"a")
        share = owner.add("ab")
        route = f"folders/{share['id']}"
        wait_for("initial signed manifest", 35,
                 lambda: manifest_index_ready(owner, share["id"], len(expected_a)))
        expected_b = {**expected_a, b"f256": 7, b"f257": 3}

        def update():
            (owner.share / "f256").write_bytes(b"changed")
            (owner.share / "f257").write_bytes(b"new")
            owner.control("share_rescan", id=share["id"])

            def updated():
                rows = owner.http("GET", route + "/files")["files"]
                return {row["path"].encode(): row["size"] for row in rows} == expected_b

            wait_for("new signed snapshot indexed", 35, updated)

        self.assertIs(exchange("interleaved_channels", port=owner.peer_port,
                               read_key=share["read_key"], update=update,
                               expected_a={name.decode(): size for name, size in expected_a.items()}), True)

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
        # The dedicated passive sender serves authentic signed manifests at
        # fixed page sizes; the target must actually pull and persist them.
        directory = str(Path(__file__).resolve().parent)
        bootstrap = (
            f"import sys; sys.path.insert(0, {directory!r}); "
            "from test_manifest_pages import serve_fixture; serve_fixture()"
        )
        owner = self.make_node("manifest-owner", command=rustle_spec([sys.executable, "-c", bootstrap]))
        read_key, paths = create_share(owner, wait_complete=True)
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
