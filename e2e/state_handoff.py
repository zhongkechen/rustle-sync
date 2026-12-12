# SPDX-License-Identifier: MPL-2.0

"""Opt-in acceptance test for a single data volume shared by two daemons.

Run with a Python daemon and a Rust daemon executable (shell-style commands).
This is separate from the peer protocol compatibility suite: the two
implementations take turns owning exactly the same persisted node.
"""

import argparse
from pathlib import Path
import subprocess
import tempfile

from client_adapters import RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def handoff(first, second, initial):
    with tempfile.TemporaryDirectory(prefix="rustle-state-handoff-") as folder:
        root = Path(folder)
        a_peer, a_http, b_peer, b_http = allocate_ports(4)
        node = RustleAdapter(first, initial, root / "handoff", a_peer, a_http)
        follower = RustleAdapter(first, "follower", root / "follower", b_peer, b_http)
        try:
            node.start(10)
            follower.start(10)
            identity = node.http("GET", "client")["peerid"]
            owner = node.add("ab")
            key = owner["id"]
            joined = follower.add("ab", owner["read_key"])
            follower.connect(joined["id"], node)
            source = node.share / "handoff.txt"
            target = follower.share / source.name
            source.write_bytes(b"before the handoff")
            wait_for("initial file", 15,
                     lambda: target.is_file() and target.read_bytes() == b"before the handoff")
            node.http("PATCH", "client", {"paused": True})

            first_command = node.command
            node.command = second
            blocked = subprocess.run(
                node.launch_command(),
                cwd=node.root, capture_output=True, timeout=8,
            )
            node.command = first_command
            require(blocked.returncode != 0 and b"already in use" in blocked.stderr.lower(),
                    "the second daemon must reject the occupied state directory")

            node.stop()
            node.command = second
            node.start(10)
            client = node.http("GET", "client")
            require(client["peerid"] == identity,
                    f"{initial}: first handoff allocated a different device ID")
            require(client["paused"], f"{initial}: first handoff lost paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: first handoff lost the existing share")
            node.http("PATCH", "client", {"paused": False})
            source.unlink()
            wait_for("deletion from replacement daemon", 15, lambda: not target.exists())

            node.stop()
            node.command = first
            node.start(10)
            client = node.http("GET", "client")
            require(client["peerid"] == identity and not client["paused"],
                    f"{initial}: return handoff lost identity or updated paused state")
            require(node.http("GET", f"folders/{key}")["path"] == str(node.share),
                    f"{initial}: return handoff lost the existing share")
            source.write_bytes(b"after returning")
            wait_for("new version after return handoff", 15,
                     lambda: target.is_file() and target.read_bytes() == b"after returning")
        finally:
            node.stop()
            follower.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, help="Python implementation command")
    parser.add_argument("--rust", required=True, help="Rust implementation command")
    args = parser.parse_args()
    commands = list(map(command_prefix, (args.python, args.rust)))
    handoff(*commands, initial="Python")
    handoff(*reversed(commands), initial="Rust")


if __name__ == "__main__":
    main()
