# SPDX-License-Identifier: MPL-2.0

"""Wire protocol fixtures run out of process; the E2E runner owns its daemons."""

from contextlib import contextmanager, redirect_stdout
from ipaddress import ip_address
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import traceback
import unittest

from client_adapters import LOOPBACK
from disk_contract import encode


def exchange(operation, *, update=None, **payload):
    """Run a protocol probe, optionally pausing for an externally driven change."""
    assert "rustle_sync" not in sys.modules, "runner imported implementation"
    with subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve())],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        def send(message):
            process.stdin.write(json.dumps(message).encode() + b"\n")
            process.stdin.flush()

        deadline = time.monotonic() + 180
        pending = b""

        def receive():
            nonlocal pending
            while b"\n" not in pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    raise AssertionError("Wire fixture timed out")
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    raise AssertionError(f"Wire fixture closed without reply (exit {process.poll()})")
                pending += data
                if len(pending) > 1024 * 1024:
                    raise AssertionError("Wire fixture reply too large")
            line, pending = pending.split(b"\n", 1)
            try:
                reply = json.loads(line)
            except ValueError:
                raise AssertionError("Invalid wire fixture reply") from None
            if not isinstance(reply, dict):
                raise AssertionError("Unexpected wire fixture reply")
            return reply

        try:
            send({"operation": operation, **payload})
            reply = receive()
            if update is not None:
                if reply == {"update": True}:
                    update()
                    send({"updated": True})
                    reply = receive()
                elif "failure" not in reply:
                    raise AssertionError("Wire fixture did not request the required update")
            if "failure" in reply:
                raise AssertionError(f"Wire fixture failed: {reply['failure']}")
            if set(reply) != {"value"}:
                raise AssertionError("Unexpected wire fixture reply")
            process.stdin.close()
            if process.wait(timeout=max(0.001, deadline - time.monotonic())):
                raise AssertionError(f"Wire fixture exited with status {process.returncode}")
            assert "rustle_sync" not in sys.modules, "runner imported implementation"
            return reply["value"]
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def directory_queries(self, port, read_key, dirs, counts, expected):
    from rustle_sync.client import Client
    from rustle_sync.protocol import open_share, transport

    paths = [f"/{directory}/".encode() for directory in dirs]
    expected = set(expected)

    @contextmanager
    def connection():
        address = ip_address(LOOPBACK)
        with transport(address, port) as wire:
            tunnel, channel, verifier, root = open_share(
                wire, address, port, read_key.encode(),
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
        encoded_manifest = {}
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
                for entry in page[b"files"]:
                    path = tuple(entry[b"main"][b"path"])
                    encoded_manifest[path] = encode(entry)
                remaining -= len(entries)
                self.assertEqual(page[b"more"], remaining)
                if remaining:
                    tunnel.message(channel, {b"m": b"get_files_next"})
        self.assertEqual(fetched, expected)
        # Prefix unions keep component boundaries, deduplicate ancestors and
        # repeated queries, and preserve exactly the signed bytes and order.
        # Include a 300-file subtree so this exercises continuation too.
        for requested in (
            [paths[1] + b"file-0001", paths[1], paths[1], paths[0], b"/dir-000/"],
            [paths[1], b"//", paths[0]],
        ):
            prefixes = [tuple(part for part in raw.split(b"/") if part) for raw in requested]
            expected_rows = [(path, entry) for path, entry in sorted(encoded_manifest.items())
                             if any(path[:len(prefix)] == prefix for prefix in prefixes)]
            remaining = len(expected_rows)
            returned = []
            tunnel.message(channel, {b"m": b"get_files", b"paths": requested})
            while True:
                page = tunnel.expect(channel, b"files")
                self.assertEqual(len(page[b"files"]), min(256, remaining))
                for entry in page[b"files"]:
                    returned.append((tuple(entry[b"main"][b"path"]), encode(entry)))
                remaining -= len(page[b"files"])
                self.assertEqual(page[b"more"], remaining)
                if not remaining:
                    break
                tunnel.message(channel, {b"m": b"get_files_next"})
            self.assertEqual(returned, expected_rows)

        # New root publication on this channel invalidates the old cursor.
        # The interleaved-state test separately covers a different channel.
        tunnel.message(channel, {b"m": b"get_files", b"paths": [b"/"]})
        self.assertGreater(tunnel.expect(channel, b"files")[b"more"], 0)
        tunnel.message(channel, {b"m": b"get_root", b"time": int(time.time())})
        tunnel.expect(channel, b"root")
        tunnel.message(channel, {b"m": b"get_files_next"})
        exhausted = tunnel.expect(channel, b"files")
        self.assertEqual((exhausted[b"files"], exhausted[b"more"]), ([], 0))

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
    client = Client(LOOPBACK, port, read_key)
    listing = client.list_entries()
    self.assertEqual({entry.path for entry in listing}, expected)
    self.assertEqual(len(listing), len(expected))
    return True


def interleaved_channels(self, port, read_key, expected_a, update):
    from rustle_sync.manifest import node_children
    from rustle_sync.protocol import StandardKey, open_share, open_state, transport
    from rustle_sync.tree import Tree

    expected_a = {name.encode(): size for name, size in expected_a.items()}
    key = StandardKey(read_key)
    address = ip_address(LOOPBACK)
    with transport(address, port) as wire:
        tunnel, a, verifier_a, root_a = open_share(
            wire, address, port, read_key.encode())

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
        update()
        expected_b = {**expected_a, b"f256": 7, b"f257": 3}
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
    return True


def availability(self, port, read_key, name, previous):
    from rustle_sync.peer import remote_tree
    from rustle_sync.protocol import open_share, transport

    address = ip_address(LOOPBACK)
    with transport(address, port) as wire:
        tunnel, channel, verifier, root = open_share(wire, address, port, read_key.encode())
        tree = remote_tree(tunnel, channel, verifier, root)
        self.assertEqual(set(tree.entries), {(name.encode(),)})
        entry = tree.entries[(name.encode(),)]
        self.assertEqual(entry[b"main"][b"state"], 1)
        self.assertEqual(entry[b"main"][b"npieces"], 1)
        tunnel.message(channel, {b"m": b"get_have_pieces",
                                 b"prev_hash": bytes.fromhex(previous) if previous is not None else bytes(20)})
        reply = tunnel.expect(channel, b"have_pieces")
        tunnel.mux(4, channel)
        return encode([root, entry, reply]).hex()


def main():
    request = json.loads(sys.stdin.readline())
    operation = request.pop("operation")
    reply = sys.stdout

    def update():
        print(json.dumps({"update": True}), file=reply, flush=True)
        if json.loads(sys.stdin.readline()) != {"updated": True}:
            raise ValueError("Fixture update not confirmed")

    handlers = {"directory_queries": directory_queries,
                "interleaved_channels": interleaved_channels, "availability": availability}
    try:
        with redirect_stdout(sys.stderr):
            if operation == "interleaved_channels":
                request["update"] = update
            value = handlers[operation](unittest.TestCase(), **request)
        print(json.dumps({"value": value}), file=reply, flush=True)
    except Exception as error:
        # Report assertion locations but never include values, request keys,
        # or implementation logs in the parent process.
        frames = traceback.extract_tb(error.__traceback__)
        detail = " -> ".join(f"{Path(frame.filename).name}:{frame.lineno}" for frame in frames)
        print(json.dumps({"failure": f"{type(error).__name__} ({detail})"}), file=reply, flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
