# SPDX-License-Identifier: MPL-2.0

"""Portable metadata checks using only a connected pair and its public files."""

from contextlib import suppress
from hashlib import sha256

from sync_scenarios import wait_for, write


def run_file_mtime(target, peer, *, timeout, report_initial=None):
    """The read-only target receives bytes and whole-second mtimes from the writer."""
    # A nested path exercises normal directory materialization, without claiming
    # that the peer preserves directory mtimes or permission bits.
    name = "metadata/file.txt"
    path = target.share / name

    for index, (payload, mtime) in enumerate((
        (b"first file revision\n", 1700000000),
        (b"second file revision\n", 1700000100),
    )):
        expected = sha256(payload).digest()
        write(peer, name, payload, mtime=mtime)

        def received():
            target.alive()
            peer.alive()
            with suppress(FileNotFoundError):
                return sha256(path.read_bytes()).digest() == expected
            return False

        delivered = False
        try:
            wait_for(f"target to receive metadata revision {index + 1} (SHA-256)", timeout, received)
            delivered = True
        finally:
            if index == 0 and report_initial is not None:
                report_initial(delivered)

        def matches_mtime():
            if not received():
                return False
            with suppress(FileNotFoundError):
                return path.stat().st_mtime_ns // 1_000_000_000 == mtime
            return False

        wait_for(f"target to preserve file mtime for revision {index + 1}", timeout, matches_mtime)
