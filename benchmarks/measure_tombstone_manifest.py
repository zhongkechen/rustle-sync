#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Measure real daemon manifest queries against a disposable signed v1 index.

The fixture seeds only a stopped target's store; no files, keys or databases
from another client are used. This is a manifest-serving experiment, not an
initial import or sustained multi-peer workload.
"""

import argparse
import base64
from contextlib import closing
from hashlib import sha1, sha256
from ipaddress import ip_address
import json
from pathlib import Path
import sqlite3
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from rustle_sync.codec import decode, encode
from rustle_sync.protocol import StandardKey, open_share, transport
from rustle_sync.store import FileRecord, Store

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))
from client_adapters import LOOPBACK, port_lease_scope
from compat import allocate_ports, command_prefix
from rustle_adapter import rustle_spec

# Public, deterministic test seed; never use for a real share.
KEY = StandardKey(b"A" + base64.b32encode(bytes(range(20))))
OWNER = bytes(range(20))
PAYLOAD_HASH = sha1(sha1(b"x").digest()).digest()
UPDATED_NAME = b"removed-00000000"


def record(name, state, version):
    main = {b"path": [name], b"state": state, b"type": 1,
            b"owner": OWNER, b"time": version, b"otime": version,
            b"mtime": 1700000000, b"perm": 0o644, b"size": 1,
            b"hash": PAYLOAD_HASH, b"npieces": 1}
    return FileRecord({b"main": main, b"sig": KEY.sign_manifest(main), b"have": 0})


def seed(node, folder, tombstones, live_count):
    with closing(Store(node.state)) as store:
        store.set_setting(f"public:{folder}", KEY.public.hex())
        batch = {}
        for state, count, stem in ((2, tombstones, "removed"), (1, live_count, "keep")):
            for index in range(count):
                name = f"{stem}-{index:08d}".encode()
                batch[(name,)] = record(name, state, index + 1)
                if len(batch) == 512:
                    store.put_files(folder, batch)
                    batch.clear()
        if batch:
            store.put_files(folder, batch)


def expected(node, folder):
    """Stream canonical bytes from the stopped v1 store in flat path order."""
    root, digest = sha1(), sha256()
    count = 0
    with closing(sqlite3.connect(node.state / "rustle-sync.sqlite3")) as db:
        for path, raw in db.execute("SELECT path, entry FROM files WHERE folder=? ORDER BY path", (folder,)):
            entry = decode(raw)
            if entry[b"main"][b"path"] != [path] or encode(entry) != raw:
                raise RuntimeError("Fixture row is not a canonical flat signed record")
            root.update(sha1(encode(entry[b"main"])).digest())
            digest.update(raw)
            count += 1
    return root.digest(), digest.digest(), count


def process_memory(node):
    try:
        status = dict(line.split(":", 1) for line in
                      (Path("/proc") / str(node.process.pid) / "status").read_text().splitlines() if ":" in line)
        return {field: int(status[field].split()[0]) * 1024 for field in ("VmRSS", "VmHWM")}
    except (OSError, KeyError, ValueError):
        return {"VmRSS": None, "VmHWM": None}


def storage_bytes(node):
    return sum(path.stat().st_size for path in node.state.glob("rustle-sync.sqlite3*"))


def read_inventory(tunnel, channel, verifier, node, expected_count, expected_digest):
    digest = sha256()
    start = monotonic()
    tunnel.message(channel, {b"m": b"get_files", b"paths": [b"/"]})
    page = tunnel.expect(channel, b"files")
    first_seconds = monotonic() - start
    # The first page has arrived, but the rest of the cursor is still active.
    memory = process_memory(node)
    count, previous = 0, None
    while True:
        for entry in page[b"files"]:
            main = entry[b"main"]
            path = tuple(main[b"path"])
            if previous is not None and previous >= path:
                raise RuntimeError("Manifest order or uniqueness changed")
            previous = path
            KEY.verify_manifest(verifier, entry[b"sig"], main)
            digest.update(encode(entry))
            count += 1
        if page[b"more"] != expected_count - count:
            raise RuntimeError("Incorrect continuation count")
        if not page[b"more"]:
            break
        if not page[b"files"]:
            raise RuntimeError("Non-advancing manifest cursor")
        tunnel.message(channel, {b"m": b"get_files_next"})
        page = tunnel.expect(channel, b"files")
    if count != expected_count or digest.digest() != expected_digest:
        raise RuntimeError("Complete signed inventory differs from v1 store")
    return {"first_page_seconds": first_seconds, "complete_seconds": monotonic() - start,
            "first_page_memory": memory, "digest": digest.hexdigest()}


def snapshot(node, fixture, idle_seconds, repeat, *, changed=False):
    root, digest, count = fixture
    memory_at_start = process_memory(node)
    address = ip_address(LOOPBACK)
    with transport(address, node.peer_port) as wire:
        start = monotonic()
        tunnel, channel, verifier, advertised = open_share(wire, address, node.peer_port, KEY.read_key.encode(), verbose=False)
        if advertised != root:
            raise RuntimeError("Advertised root differs from signed SQLite records")
        root_seconds = monotonic() - start
        sleep(idle_seconds)
        idle_memory = process_memory(node)
        samples = []
        # A narrow union with duplicate/overlapping query syntax and a miss.
        paths = [b"keep-00000000", UPDATED_NAME, b"/" + UPDATED_NAME + b"/", b"/missing/"]
        want = [record(b"keep-00000000", 1, 1).entry,
                record(UPDATED_NAME, 1 if changed else 2, count + 1 if changed else 1).entry]
        for _ in range(repeat):
            start = monotonic()
            tunnel.message(channel, {b"m": b"get_files", b"paths": paths})
            response = tunnel.expect(channel, b"files")
            samples.append(monotonic() - start)
            if response[b"more"] or response[b"files"] != want:
                raise RuntimeError("Narrow prefix query changed")
        result = read_inventory(tunnel, channel, verifier, node, count, digest)
        tunnel.mux(4, channel)
    result.update(root_seconds=root_seconds, idle_seconds=idle_seconds, idle_memory=idle_memory,
                  startup_memory=memory_at_start, peak_memory=process_memory(node),
                  narrow_median_seconds=median(samples), narrow_samples=len(samples))
    return result


def run_case(root, command, count, live_count, timeout, idle_seconds, repeat, restart_command=None):
    ports = allocate_ports(2)

    def make_node(executable):
        return rustle_spec(executable).make("target", root, *ports, config={"folder_rescan_interval": 600})

    node = make_node(command)
    try:
        node.start(timeout)
        folder = node.http("POST", "folders", {
            "path": str(node.share), "secret": KEY.read_key, "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })["id"]
        node.stop()
        seed(node, folder, count, live_count)
        initial = expected(node, folder)
        if initial[2] != count + live_count:
            raise RuntimeError("Invalid fixture size")
        disk_before = storage_bytes(node)
        start = monotonic()
        node.start(timeout)
        cold_seconds = monotonic() - start
        baseline = snapshot(node, initial, idle_seconds, repeat)
        node.stop()
        # A legitimate newer signed recreation of one old path. Commit using
        # the unchanged v1 Store, then restart and verify all rows/root again.
        start = monotonic()
        with closing(Store(node.state)) as store:
            store.put_files(folder, {(UPDATED_NAME,): record(UPDATED_NAME, 1, initial[2] + 1)})
        update_seconds = monotonic() - start
        updated = expected(node, folder)
        if updated[0] == initial[0] or updated[1] == initial[1] or updated[2] != initial[2]:
            raise RuntimeError("Same-path recreation did not replace the previous version")
        # Optionally exercise a real stopped-volume handoff to the other
        # installed implementation; no two processes open the same store.
        if restart_command is not None:
            node = make_node(restart_command)
        start = monotonic()
        node.start(timeout)
        restart_seconds = monotonic() - start
        after = snapshot(node, updated, idle_seconds, repeat, changed=True)
        node.stop()
        if expected(node, folder) != updated:
            raise RuntimeError("Fixture changed across daemon restart")
        return {"tombstones": count, "live_entries": live_count, "storage_bytes": disk_before,
                "cold_start_seconds": cold_seconds, "initial": baseline,
                "stopped_sqlite_update_seconds": update_seconds, "restart_seconds": restart_seconds,
                "recreated": after, "updated_storage_bytes": storage_bytes(node),
                "switched_executable": restart_command is not None}
    finally:
        node.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Rustle executable or command")
    parser.add_argument("--restart-target", help="Optional other Rustle executable for the stopped-volume restart")
    parser.add_argument("--entries", type=int, nargs="+", default=[1000, 20000, 200000])
    parser.add_argument("--live-entries", type=int, default=66)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--idle-seconds", type=float, default=2)
    parser.add_argument("--repeat", type=int, default=10)
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if min(args.entries) <= 0 or min(args.live_entries, args.timeout, args.repeat) <= 0 or args.idle_seconds < 0:
        parser.error("entry counts, timeout and repeat must be positive; idle time cannot be negative")
    command = command_prefix(args.target)
    restart_command = command_prefix(args.restart_target) if args.restart_target else None
    for count in args.entries:
        with TemporaryDirectory(prefix="rustle-manifest-", dir=args.work_dir) as work, port_lease_scope():
            print(json.dumps(run_case(Path(work).resolve(), command, count, args.live_entries,
                                      args.timeout, args.idle_seconds, args.repeat,
                                      restart_command=restart_command)), flush=True)


if __name__ == "__main__":
    main()
