#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Opt-in comparison of signed history imports using isolated, real loopback daemons."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

# Reuse the source checkout's process helpers without registering benchmark cases.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))

from compat import allocate_ports, command_prefix
from disk_contract import data, decode
from rustle_adapter import rustle_spec
from sync_scenarios import wait_for


def signed_index(node, folder):
    rows = data(node, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (folder,))
    return {path: (entry[b"main"], entry[b"sig"]) for path, blob in rows for entry in (decode(blob),)}


def row_count(node, folder):
    return data(node, "SELECT COUNT(*) FROM files WHERE folder=?", (folder,))[0][0]


def process_counters(pid):
    proc = Path("/proc") / str(pid)
    try:
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        peak_rss = int(fields["VmHWM"].split()[0]) * 1024
    except (OSError, KeyError, ValueError):
        peak_rss = None
    try:
        fields = dict(line.split(":", 1) for line in (proc / "io").read_text().splitlines())
        written = int(fields["write_bytes"])
    except (OSError, KeyError, ValueError):
        written = None
    return peak_rss, written


def summarize(samples, errors):
    samples = sorted(samples)
    return {
        "samples": len(samples), "errors": errors,
        "p95_ms": round(1000 * samples[(len(samples) * 95 - 1) // 100], 2) if samples else None,
        "max_ms": round(1000 * samples[-1], 2) if samples else None,
    }


def run_case(root, sender, receiver, count, live_count, timeout):
    ports = allocate_ports()
    with ExitStack() as stack:
        owner = rustle_spec(sender).make("sender", root / "sender", *ports[:2])
        target = rustle_spec(receiver).make("receiver", root / "receiver", *ports[2:])
        # Sample the service, not command-adapter process launch time.
        for node in (owner, target):
            stack.callback(node.stop)
        history = [owner.share / f"removed-{i:05d}" for i in range(count)]
        for path in history:
            path.write_bytes(b"initial payload")
        live = owner.share / "keep"
        live_paths = [live, *(owner.share / f"retained-{i:05d}" for i in range(live_count - 1))]
        for path in live_paths:
            path.write_bytes(b"retained file")
        expected_count = count + live_count
        markers = {f"{path.name}.rsls" for path in live_paths}

        owner.start(15)
        share = owner.add("ab")
        wait_for("publish initial files", timeout, lambda: row_count(owner, share["id"]) == expected_count)
        for path in history:
            path.unlink()

        expected = None
        def published_tombstones():
            nonlocal expected
            signed = signed_index(owner, share["id"])
            if len(signed) != expected_count or sum(main[b"state"] == 2 for main, _ in signed.values()) != count:
                return False
            expected = signed
            return True

        wait_for("publish signed tombstones", timeout, published_tombstones)
        target.start(15)
        fid = target.http("POST", "folders", {
            "path": str(target.share), "secret": share["read_key"], "selectivesync": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })["id"]
        route = f"folders/{fid}"
        target.http("PATCH", route + "/prefs", {"placeholders": True})
        pid = target.process.pid
        _, before_write = process_counters(pid)
        endpoints = {"health": "client", "files": route + "/files"}
        samples = {endpoint: [] for endpoint in endpoints}
        errors = dict.fromkeys(endpoints, 0)
        start = monotonic()
        first_row = None
        target.connect(fid, owner)

        while True:
            target.alive()
            now = monotonic()
            rows = row_count(target, fid)
            if first_row is None and rows:
                first_row = now - start
            if rows == expected_count and all((target.share / name).is_file() for name in markers):
                elapsed = monotonic() - start
                break
            if now - start > timeout:
                raise RuntimeError(f"import timed out with {rows}/{expected_count} rows")
            for endpoint, api_path in endpoints.items():
                t = monotonic()
                try:
                    target.http("GET", api_path)
                    samples[endpoint].append(monotonic() - t)
                except (OSError, RuntimeError):
                    errors[endpoint] += 1
            sleep(0.25)

        peak_rss, written = process_counters(pid)
        actual = signed_index(target, fid)
        if actual != expected or any((target.share / path.name).exists() for path in live_paths):
            raise RuntimeError("signed index or selective-download state differs after import")
        if {p.name for p in target.share.glob("*.rsls")} != markers:
            raise RuntimeError("expected placeholders for live files only")
        target.stop()
        owner.stop()
        target.start(15)
        if signed_index(target, fid) != expected or {p.name for p in target.share.glob("*.rsls")} != markers:
            raise RuntimeError("index or placeholder changed after restarting without the sender")
        owner.start(15)
        file, = [item for item in target.http("GET", route + "/files")["files"] if item["path"] == "keep"]
        target.http("PATCH", route + f"/files/{file['id']}", {"download": True})
        dest = target.share / "keep"
        expected_hash = sha256(live.read_bytes()).digest()
        wait_for("download after restart", timeout,
                 lambda: dest.exists() and sha256(dest.read_bytes()).digest() == expected_hash)
        return {
            "tombstones": count, "live_files": live_count, "elapsed_seconds": round(elapsed, 3),
            "time_to_first_row_seconds": round(first_row, 3),
            "process_peak_rss_bytes": peak_rss,
            "process_storage_write_bytes": written - before_write if written is not None and before_write is not None else None,
            "management": {endpoint: summarize(samples[endpoint], errors[endpoint]) for endpoint in endpoints},
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sender", required=True, help="Rustle executable or command")
    parser.add_argument("--receiver", required=True, help="Rustle executable or command")
    parser.add_argument("--entries", type=int, nargs="+", default=[1000, 5000, 20000])
    parser.add_argument("--live-entries", type=int, default=1, help="Retained live files (default: 1)")
    parser.add_argument("--timeout", type=int, default=1800, help="Per-phase timeout in seconds")
    parser.add_argument("--work-dir", type=Path, default=None, help="Parent directory for disposable test data")
    args = parser.parse_args()
    if min(args.entries) <= 0 or args.live_entries <= 0 or args.timeout <= 0:
        parser.error("entry counts and timeout must be positive")
    sender = command_prefix(args.sender)
    receiver = command_prefix(args.receiver)
    for size in args.entries:
        with TemporaryDirectory(prefix="rustle-history-", dir=args.work_dir) as work:
            print(json.dumps(run_case(Path(work).resolve(), sender, receiver, size, args.live_entries, args.timeout)), flush=True)


if __name__ == "__main__":
    main()
