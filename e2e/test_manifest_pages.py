# SPDX-License-Identifier: MPL-2.0

"""Large signed manifest compatibility and persisted selective-sync indexes."""

from pathlib import Path
import sys

from disk_contract import data
from fixtures import DaemonTestCase
from http_helpers import legacy_session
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
    (owner.share / "bulk").mkdir()
    for path, payload in paths.items():
        (owner.share / path).write_bytes(payload)
    owner.start(10)
    return owner.add("ab")["read_key"], paths


def start_selective(receiver, owner, read_key):
    receiver.start(10)
    fid = receiver.add("ab", read_key)["id"]
    receiver.http("PATCH", f"folders/{fid}", {"synclevel": 1})
    receiver.connect(fid, owner)
    return fid


def saved_index(receiver, fid):
    return data(receiver, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,))


class ManifestPageTests(DaemonTestCase):
    port_pairs = 4

    @requires_version("rustle", feature="selective-sync")
    def test_large_standard_share_index_from_peer(self):
        owner = self.make_node("owner", command=self.peer_command)
        read_key, paths = create_share(owner)
        receiver = self.make_node("receiver")
        fid = start_selective(receiver, owner, read_key)
        want = {*paths, "bulk"}
        wait_for("paged index from the selected peer", 25,
                 lambda: {raw.decode() for raw, _ in saved_index(receiver, fid)} == want)
        self.assertFalse(any((receiver.share / path).is_file() for path in paths))

    @requires_version("rustle", feature="selective-sync")
    def test_large_signed_manifest_pages(self):
        # Stock peers batch at 256; only this sender's test fixture forces wider pages.
        directory = str(Path(__file__).resolve().parent)
        bootstrap = (
            f"import sys; sys.path.insert(0, {directory!r}); "
            "from test_manifest_pages import serve_fixture; serve_fixture()"
        )
        owner = self.make_node("manifest-owner", command=[sys.executable, "-c", bootstrap])
        read_key, paths = create_share(owner)
        sent = owner.root / "pages-sent"
        chosen = sorted(paths)[-1]
        expected_count = len(paths) + 1  # Include the signed directory entry.
        reference = None
        for limit in (256, 512, 513):
            (owner.root / "page-size").write_text(str(limit))
            sent.write_text("")
            if owner.process.poll() is not None:
                owner.start(10)
            receiver = self.make_node(f"receive-{limit}")
            fid = start_selective(receiver, owner, read_key)
            route = f"folders/{fid}"
            remaining = expected_count - limit
            first = f"get_files {limit} {remaining}"
            last = f"get_files_next {remaining % limit or limit} 0"

            def indexed():
                return len(saved_index(receiver, fid)) == expected_count

            wait_for(
                f"{limit}-entry signed page, continuation and complete index",
                25,
                lambda: {first, last} <= set(sent.read_text().splitlines()) and indexed(),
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
                wait_for("full manifest download", 60, lambda: all(
                    (receiver.share / path).is_file() and (receiver.share / path).read_bytes() == payload
                    for path, payload in paths.items()
                ))
            receiver.stop()
