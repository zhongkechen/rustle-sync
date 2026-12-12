# SPDX-License-Identifier: MPL-2.0

"""Reject inconsistent v1 volumes without repairing or rewriting them."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for, write


def check_volume(writer, reader, sql, match, label):
    with TemporaryDirectory(prefix="rustle-invalid-volume-") as directory:
        node = RustleAdapter(writer, "writer", Path(directory), *allocate_ports(2))
        db_path = node.state / "rustle-sync.sqlite3"
        try:
            node.start(10)
            owner = node.add("ab")
            write(node, "one", b"this version must remain unchanged")
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                wait_for("signed file index", 10, lambda: db.execute(
                    "SELECT 1 FROM files WHERE folder=? AND path=?", (owner["id"], b"one")
                ).fetchone() is not None)
        finally:
            node.stop()

        # Alter only the selected field on a stopped volume with a valid signed file.
        with closing(sqlite3.connect(db_path)) as db, db:
            changed = db.execute(sql)
            if changed.rowcount != 1:
                raise AssertionError(f"{label}: expected to change exactly one row")
        before = db_path.read_bytes()
        node.command = reader
        try:
            refused = subprocess.run(
                node.launch_command(), cwd=node.root, capture_output=True, text=True, timeout=8,
            )
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{label}: daemon stayed running with inconsistent data") from None
        if not refused.returncode or match not in refused.stderr.lower():
            raise AssertionError(f"{label}: expected refusal mentioning {match!r}, got {refused.stderr!r}")
        if db_path.read_bytes() != before:
            raise AssertionError(f"{label}: refusal rewrote the database")
        if (node.share / "one").read_bytes() != b"this version must remain unchanged":
            raise AssertionError(f"{label}: refusal changed a shared file")
        print(f"{label}: rejected without rewriting", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, help="Python implementation command")
    parser.add_argument("--rust", required=True, help="Rust implementation command")
    args = parser.parse_args()
    python, rust = map(command_prefix, (args.python, args.rust))
    for writer, reader, direction in ((python, rust, "Python → Rust"), (rust, python, "Rust → Python")):
        check_volume(writer, reader, "DELETE FROM settings WHERE name='peer_id'",
                     "missing peer id", f"{direction}, missing peer ID")
        check_volume(writer, reader, "UPDATE files SET path=x'6f74686572' WHERE path=x'6f6e65'",
                     "file index path mismatch", f"{direction}, mismatched signed path")


if __name__ == "__main__":
    main()
