# SPDX-License-Identifier: MPL-2.0

"""Check the persisted Python-format contract without handing off a volume."""

import argparse
from contextlib import closing
from hashlib import sha1, shake_256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rustle_sync.codec import decode

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for

PAST = (b"first archived payload" * 900, b"second archived payload" * 900)
PAYLOAD = shake_256(b"state files contract").digest(4 * 1024 * 1024)
OLD_NAME = b"history.bin"
PARTIAL_NAME = b"incomplete.bin"


def require(satisfied, explanation):
    if not satisfied:
        raise AssertionError(explanation)


def basename_bytes(value):
    return [os.fsdecode(part) for part in value.split(b"/")]


def verify_archives(db, directory, fid):
    rows = db.execute(
        "SELECT root, path, stored, hash, archived_at, mode, reason, stamp "
        "FROM archives WHERE folder=? ORDER BY archived_at",
        (fid,),
    ).fetchall()
    require(len(rows) == 2, f"expected two archive records, got {len(rows)}")
    for row, expected in zip(rows, PAST):
        root, path, stored, digest, archived_at, mode, reason, stamp = row
        require(root == os.fsencode(directory) and path == OLD_NAME, "archive points at the wrong file")
        parts = basename_bytes(stored)
        require(all(part not in ("", ".", "..") for part in parts), "unsafe archive-relative path")
        disk = directory.joinpath(".sync", "Archive", *parts)
        require(disk.is_file() and not disk.is_symlink(), "archive payload is missing")
        require(disk.read_bytes() == expected, "archive payload does not match the original bytes")
        # Both test payloads are shorter than the 32 KiB minimum piece size.
        require(digest == sha1(sha1(expected).digest()).digest(), "archive digest mismatch")
        meta = disk.stat()
        require(decode(stamp) == [meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns],
                "archive fingerprint does not describe the stored payload")
        require(archived_at >= 10**18 and 0 <= mode <= 0o777, "archive timestamp or mode is not canonical")
        require(reason in ("replace", "delete"), f"unexpected archive reason: {reason}")


def verify_pieces(db, state, fid):
    [(path, raw, metadata)] = db.execute(
        "SELECT path,entry,info FROM partial_files WHERE folder=?", (fid,)
    ).fetchall()
    entry, info = decode(raw), decode(metadata)
    require(path == PARTIAL_NAME and entry[b"main"][b"path"] == [PARTIAL_NAME],
            "partial row does not refer to the intended file")
    require(info[b"length"] == len(PAYLOAD), "wrong signed version size")
    length = info[b"piece length"]
    expected_hashes = b"".join(sha1(PAYLOAD[i:i + length]).digest() for i in range(0, len(PAYLOAD), length))
    require(info[b"pieces"] == expected_hashes, "index does not match the expected piece hashes")
    cache = state / "pieces" / fid / entry[b"sig"].hex()
    blobs = sorted(piece for piece in cache.iterdir() if piece.name.isdecimal())
    require(0 < len(blobs) < len(expected_hashes) // 20, "expected a partially populated piece cache")
    for piece in blobs:
        index = int(piece.name)
        require(piece.name == str(index), f"piece uses noncanonical filename: {piece.name}")
        require(piece.is_file() and not piece.is_symlink(), "piece is not a regular file")
        begin = index * length
        want = PAYLOAD[begin:begin + length]
        require(bool(want) and piece.read_bytes() == want, f"piece {index} bytes do not match its saved version")
        require(sha1(want).digest() == expected_hashes[index * 20:(index + 1) * 20],
                f"piece {index} does not match the indexed digest")
    return blobs[0]


def verify_state(receiver, fid, identity):
    state = receiver.state
    database = state / "rustle-sync.sqlite3"
    require(database.is_file() and not (state / "state.json").exists(), "expected only the canonical SQLite database")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        require(db.execute("PRAGMA application_id").fetchone() == (0x52534C53,), "incorrect disk contract identifier")
        require(db.execute("PRAGMA user_version").fetchone() == (1,), "incorrect disk contract version")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "orphaned SQLite rows")
        [(peer_id,)] = db.execute("SELECT value FROM settings WHERE name='peer_id'").fetchall()
        require(json.loads(peer_id).lower() == identity.lower(), "stored peer ID changed")
        [(raw_config,)] = db.execute("SELECT config FROM folders WHERE id=?", (fid,)).fetchall()
        config = json.loads(raw_config)
        require(config["id"] == fid and Path(config["path"]) == receiver.share, "folder registration is not portable")
        [(raw_entry, stamp)] = db.execute(
            "SELECT entry,stamp FROM files WHERE folder=? AND path=?", (fid, OLD_NAME)
        ).fetchall()
        main = decode(raw_entry)[b"main"]
        require(main[b"state"] == 2 and main[b"path"] == [OLD_NAME] and stamp is None,
                "deleted file was not persisted as a tombstone")
        require(not (receiver.share / os.fsdecode(OLD_NAME)).exists(), "deleted file remains on disk")
        require(not (receiver.share / os.fsdecode(PARTIAL_NAME)).exists(), "unfinished payload was published")
        verify_archives(db, receiver.share, fid)
        damaged = verify_pieces(db, state, fid)
        # Negative control: a full-size chunk with one corrupt byte must fail.
        original = damaged.read_bytes()
        damaged.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        try:
            try:
                verify_pieces(db, state, fid)
            except AssertionError as error:
                require("bytes do not match" in str(error), "corruption hit the wrong check")
            else:
                raise AssertionError("corrupted chunk unexpectedly passed validation")
        finally:
            damaged.write_bytes(original)


def inspect_backend(label, command):
    with TemporaryDirectory(prefix=f"rustle-state-files-{label}-") as directory:
        root = Path(directory)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        source = RustleAdapter(command, "source", root / "source", a_peer, a_http)
        receiver = RustleAdapter(command, "receiver", root / "receiver", b_peer, b_http)
        try:
            source.start(10)
            receiver.start(10)
            identity = receiver.http("GET", "client")["peerid"]
            share = source.add("ab")
            followed = receiver.add("ab", share["read_key"])
            fid = followed["id"]
            receiver.connect(fid, source)
            path = source.share / os.fsdecode(OLD_NAME)
            target = receiver.share / path.name
            for content in PAST:
                path.write_bytes(content)
                wait_for("new archived fixture payload", 20,
                         lambda: target.is_file() and target.read_bytes() == content)
            path.unlink()
            wait_for("delete fixture to reach receiver", 20, lambda: not target.exists())
            receiver.http("PATCH", "client/settings", {"dlrate": 512})
            (source.share / os.fsdecode(PARTIAL_NAME)).write_bytes(PAYLOAD)

            def partial_ready():
                files = receiver.http("GET", f"folders/{fid}/files")["files"]
                return any(item["path"] == os.fsdecode(PARTIAL_NAME) and 25 <= item["progress"] < 100
                           for item in files)

            wait_for("partially persisted download", 20, partial_ready)
        finally:
            receiver.stop()
            source.stop()
        verify_state(receiver, fid, identity)
        print(f"{label}: SQLite references, tombstone, archived bytes and partial pieces verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, help="Python implementation command")
    parser.add_argument("--rust", required=True, help="Rust implementation command")
    args = parser.parse_args()
    for label, command in (("python", args.python), ("rust", args.rust)):
        inspect_backend(label, command_prefix(command))


if __name__ == "__main__":
    main()
