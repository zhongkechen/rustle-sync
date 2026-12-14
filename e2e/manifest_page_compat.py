# SPDX-License-Identifier: MPL-2.0

"""Exercise real daemons against large signed pages from a fixture-only sender."""

import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from disk_contract import data
from http_helpers import legacy_session
from sync_scenarios import wait_for


def sender():
    from rustle_sync.__main__ import main
    from rustle_sync.peer import PeerSession

    ordinary = PeerSession.state

    def state(self, chan, channel, message):
        kind = message[b"m"]
        if kind not in (b"get_files", b"get_files_next"):
            return ordinary(self, chan, channel, message)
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


def check(target):
    paths = {f"bulk/entry-{i:04d}": f"manifest fixture {i}".encode() for i in range(514)}
    chosen = sorted(paths)[-1]
    with TemporaryDirectory(prefix="rustle-manifest-") as tmp:
        root = Path(tmp)
        ports = iter(allocate_ports(8))
        owner = RustleAdapter(
            [sys.executable, str(Path(__file__).resolve()), "--sender"],
            "manifest-owner", root / "owner", next(ports), next(ports),
        )
        (owner.share / "bulk").mkdir()
        for path, payload in paths.items():
            (owner.share / path).write_bytes(payload)
        sent = owner.root / "pages-sent"
        reference = None
        try:
            owner.start(10)
            share = owner.add("ab")
            for limit in (256, 512, 513):
                if owner.process.poll() is not None:
                    owner.start(10)
                receiver = RustleAdapter(
                    target, f"receive-{limit}", root / f"receive-{limit}", next(ports), next(ports),
                )
                try:
                    (owner.root / "page-size").write_text(str(limit))
                    sent.write_text("")
                    receiver.start(10)
                    fid = receiver.add("ab", share["read_key"])["id"]
                    route = f"folders/{fid}"
                    receiver.http("PATCH", route, {"synclevel": 1})
                    receiver.connect(fid, owner)
                    remaining = 515 - limit
                    first = f"get_files {limit} {remaining}"
                    last = f"get_files_next {remaining % limit or limit} 0"
                    def indexed():
                        return data(receiver, "SELECT count(*) FROM files WHERE folder=?", (fid,)) == [(515,)]

                    wait_for(
                        "signed manifest pages and full file listing",
                        25,
                        lambda: sent.exists() and {first, last} <= set(sent.read_text().splitlines())
                        and indexed(),
                    )
                    assert set(paths) <= {row["path"] for row in receiver.http("GET", route + "/files")["files"]}
                    assert not any((receiver.share / path).is_file() for path in paths)
                    persisted = data(receiver, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,))
                    assert {raw.decode() for raw, _ in persisted} == {*paths, "bulk"}
                    if reference is None:
                        reference = persisted
                    assert persisted == reference
                    receiver.stop()
                    # Stop the owner too, so post-restart visibility cannot be repaired by a fresh pull.
                    owner.stop()
                    receiver.start(10)
                    assert data(receiver, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,)) == reference
                    assert set(paths) <= {row["path"] for row in receiver.http("GET", route + "/files")["files"]}
                    if limit == 513:
                        owner.start(10)
                        _, legacy = legacy_session(receiver)
                        status, _ = legacy("setfilemode", folderid=fid, path=chosen, selected=1)
                        assert status == 200
                        destination = receiver.share / chosen
                        wait_for("requested selective download", 25, lambda: destination.is_file() and destination.read_bytes() == paths[chosen])
                        assert not any((receiver.share / path).is_file() for path in paths if path != chosen)
                        receiver.http("PATCH", route, {"synclevel": 2})
                        wait_for("full manifest download", 60, lambda: all(
                            (receiver.share / path).is_file() and (receiver.share / path).read_bytes() == payload
                            for path, payload in paths.items()
                        ))
                finally:
                    receiver.stop()
        finally:
            owner.stop()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--sender"]:
        del sys.argv[1]
        sender()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--target", required=True)
        check(command_prefix(parser.parse_args().target))
        print("Signed manifest compatibility passed for 256-, 512- and 513-entry pages.")
