# SPDX-License-Identifier: MPL-2.0

"""Large signed manifest compatibility and persisted selective-sync indexes."""

from pathlib import Path
import sqlite3
import sys

from disk_contract import data, decode, verify_ab_history
from fixtures import DaemonTestCase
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
