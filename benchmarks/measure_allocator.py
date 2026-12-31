#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Compare glibc and opt-in jemalloc in the same Linux Rustle daemon build."""

import argparse
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.request import Request

# Share the signed-index reader with the large-history benchmark and use the
# regular real-daemon fixture adapter. This is an opt-in benchmark, not CI.
from measure_tombstone_import import row_count, signed_index
from client_adapters import HTTP, LOOPBACK
from compat import allocate_ports
from rustle_adapter import rustle_spec
from sync_scenarios import wait_for


DEFAULT_CONF = "background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000,abort_conf:true"
ALLOCATOR_SYMBOLS = {"malloc", "calloc", "realloc", "free", "posix_memalign"}


def clean_allocator_env():
    # Do not turn the baseline into an accidentally preloaded candidate or
    # allow an inherited malloc setting to change the experiment.
    return {key: value for key, value in os.environ.items()
            if not key.startswith(("MALLOC_", "LD_DEBUG"))
            and key not in {"LD_PRELOAD", "LD_AUDIT", "LD_BIND_NOW", "GLIBC_TUNABLES"}}


def allocator_command(binary, library=None, conf=None):
    env = clean_allocator_env()
    removed = sorted(set(os.environ) - env.keys())
    env_tool = shutil.which("env")
    if not env_tool:
        raise RuntimeError("GNU env is required")
    command = [str(Path(env_tool).resolve())]
    for name in removed:
        command += ["-u", name]
    command.append("MALLOC_ARENA_MAX=2")
    if library is not None:
        command += [f"LD_PRELOAD={library}", f"MALLOC_CONF={conf}"]
    return [*command, str(binary)]


def allocator_bindings(command, binary, library=None):
    """Ensure the executable's actual allocation symbols resolve to the intended library."""
    probe = subprocess.run(
        command[:-1] + ["LD_BIND_NOW=1", "LD_DEBUG=bindings", str(binary), "--version"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True, timeout=30)
    pattern = re.compile(
        rf"binding file {re.escape(str(binary))} \[\d+\] to (.+?) \[\d+\]: normal symbol `([^']+)'")
    found = {}
    for match in pattern.finditer(probe.stderr):
        path, symbol = match.groups()
        if symbol in ALLOCATOR_SYMBOLS:
            found[symbol] = Path(path).resolve()
    if set(found) != ALLOCATOR_SYMBOLS:
        raise RuntimeError("The executable does not expose all required dynamic allocator bindings")
    if library is None:
        if any(not re.fullmatch(r"libc(?:\.so\.6|-[0-9.]+\.so)", path.name) for path in found.values()):
            raise RuntimeError("Baseline allocator symbols do not resolve to glibc")
    elif any(path != library for path in found.values()):
        raise RuntimeError("Candidate allocator symbols do not resolve to the selected jemalloc library")
    return {"version": probe.stdout.strip(), "symbols": sorted(found),
            "bound_library": str(next(iter(found.values())))}


def file_sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def jemalloc_version(library, conf):
    # Query mallctl in a separate, disposable process; the binary probe above
    # verifies the same interposition for the actual Rust executable.
    env = {**clean_allocator_env(), "LD_PRELOAD": str(library), "MALLOC_CONF": conf}
    code = """
import ctypes
version = ctypes.c_char_p()
length = ctypes.c_size_t(ctypes.sizeof(version))
mallctl = ctypes.CDLL(None).mallctl
mallctl.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
mallctl.restype = ctypes.c_int
if mallctl(b'version', ctypes.byref(version), ctypes.byref(length), None, 0) != 0:
    raise SystemExit('mallctl version query failed')
print(version.value.decode('ascii'))
"""
    return subprocess.run([sys.executable, "-c", code], env=env, text=True,
                          capture_output=True, check=True, timeout=30).stdout.strip()


def sample_process(node, *, exact_rss=False):
    """Read per-process counters, not the memory or CPU of the whole benchmark."""
    node.alive()
    proc = Path("/proc") / str(node.process.pid)
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                  if ":" in line)
    if exact_rss:
        rss = dict(line.split(":", 1) for line in (proc / "smaps_rollup").read_text().splitlines()
                   if ":" in line)
        rss_bytes = int(rss["Rss"].split()[0]) * 1024
        anonymous_bytes = int(rss["Anonymous"].split()[0]) * 1024
    else:
        rss_bytes = int(status["VmRSS"].split()[0]) * 1024
        anonymous_bytes = int(status["RssAnon"].split()[0]) * 1024
    io = dict(line.split(":", 1) for line in (proc / "io").read_text().splitlines())
    # The command in parentheses can contain spaces and parentheses. After
    # the final ')' the third stat field (state) is the first token.
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu_seconds = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
    return {"rss_bytes": rss_bytes, "anonymous_rss_bytes": anonymous_bytes,
            "peak_rss_bytes": int(status["VmHWM"].split()[0]) * 1024,
            "cpu_seconds": cpu_seconds, "storage_write_bytes": int(io["write_bytes"])}


def verify_allocator_mapped(node, library):
    proc = Path("/proc") / str(node.process.pid)
    paths = set()
    for line in (proc / "maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and fields[5].startswith("/"):
            paths.add(Path(fields[5]).resolve())
    if library is not None and library not in paths:
        raise RuntimeError("Candidate library not mapped in receiver")
    if library is None and any("jemalloc" in path.name or "mimalloc" in path.name for path in paths):
        raise RuntimeError("Unexpected allocator mapped in baseline")


def established_to_peers(node, ports):
    """Sample actual simultaneous established outbound TCP sockets, not inferred peers."""
    proc = Path("/proc") / str(node.process.pid)
    inodes = set()
    for fd in (proc / "fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:  # A session closed during sampling.
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    count = 0
    for row in (proc / "net" / "tcp").read_text().splitlines()[1:]:
        fields = row.split()
        if fields[3] == "01" and fields[9] in inodes:
            addr, port = fields[2].split(":")
            if addr == "0100007F" and int(port, 16) in ports:
                count += 1
    return count


def placeholder_set(node):
    return {path.name for path in node.share.glob("*.rsls")}


def exact_history(node, folder, expected, markers):
    if signed_index(node, folder) != expected or placeholder_set(node) != markers:
        raise RuntimeError("Signed index or selective placeholders differ")
    actual = {path.name for path in node.share.iterdir() if path.name != ".sync"}
    if actual != markers:
        raise RuntimeError("Unexpected content in selective replica")


def new_node(stack, root, role, command, ports, parallel):
    node = rustle_spec(command).make(
        role, root / role, *ports,
        config={"folder_rescan_interval": 600, "max_parallel_peers": parallel})
    stack.callback(node.stop)
    node.start(30)
    return node


def register_selective(node, key):
    folder = node.http("POST", "folders", {
        "path": str(node.share), "secret": key, "selectivesync": True, "paused": True,
        "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
    })["id"]
    node.http("PATCH", f"folders/{folder}/prefs", {"placeholders": True})
    return folder


def resume(node, folder):
    node.http("PATCH", f"folders/{folder}/prefs", {"paused": False})


def seed_rescan(node, folder, timeout):
    # The normal adapter's 3-second management deadline is appropriate
    # for small functional cases. A synchronous disposable seed scan can
    # exceed it with tens of thousands of files. Use the benchmark's
    # explicit phase bound; do not retry an ambiguous timed-out write.
    url = f"http://{LOOPBACK}:{node.http_port}/api/v2/folders/{folder}/rescan"
    with HTTP.open(Request(url, b"{}", {"Content-Type": "application/json"},
                           method="POST"), timeout=timeout) as response:
        result = json.load(response)
        if "data" not in result:
            raise RuntimeError("Seed rescan returned an invalid response")


def prepare_peers(stack, root, command, ports, args):
    print("Preparing signed history and distinct real peer identities", file=sys.stderr, flush=True)
    owner = new_node(stack, root, "owner", command, ports[0], args.peers)
    for i in range(args.entries):
        (owner.share / f"removed-{i:06d}").write_bytes(b"disposable original content")
    live_paths = ["keep", *(f"retained-{i:06d}" for i in range(args.live_entries - 1))]
    for name in live_paths:
        (owner.share / name).write_bytes(b"retained file contents")
    share = owner.add("ab")
    fid = share["id"]
    seed_rescan(owner, fid, args.timeout)
    total = args.entries + args.live_entries
    wait_for("initial signed entries", args.timeout, lambda: row_count(owner, fid) == total)
    for i in range(args.entries):
        (owner.share / f"removed-{i:06d}").unlink()
    seed_rescan(owner, fid, args.timeout)

    def history():
        rows = signed_index(owner, fid)
        if len(rows) == total and sum(main[b"state"] == 2 for main, _ in rows.values()) == args.entries:
            return rows
        return None

    expected = None

    def tombstones_ready():
        nonlocal expected
        expected = history()
        return expected is not None

    wait_for("signed tombstone publication", args.timeout, tombstones_ready)
    markers = {name + ".rsls" for name in live_paths}
    peers = [owner]
    # Each assisting daemon has its own newly created state and independently
    # authenticated signed-history import. Many aliases of one identity
    # would not reproduce competing peer reconciliations.
    for i in range(1, args.peers):
        helper = new_node(stack, root, f"peer-{i:02d}", command, ports[i], args.peers)
        joined = register_selective(helper, share["read_key"])
        helper.connect(joined, owner)
        resume(helper, joined)
        wait_for("helper signed history", args.timeout,
                 lambda: row_count(helper, joined) == total and placeholder_set(helper) == markers)
        exact_history(helper, joined, expected, markers)
        peers.append(helper)
    identities = {peer.control("device_identity")["peerid"] for peer in peers}
    if len(identities) != args.peers:
        raise RuntimeError("Peer identities are not independent")
    return peers, identities, share["read_key"], expected, markers


def trial(stack, root, command, ports, peers, peer_ids, key, expected, markers, library, args, label):
    print(f"Starting {label} receiver trial", file=sys.stderr, flush=True)
    target = new_node(stack, root, label, command, ports, args.peers)
    verify_allocator_mapped(target, library)
    folder = register_selective(target, key)
    for peer in peers:
        target.connect(folder, peer)
    if row_count(target, folder):
        raise RuntimeError("Receiver already has history before releasing pause")
    peer_ports = {peer.peer_port for peer in peers}
    route = f"folders/{folder}"
    seen = set()
    tcp_peak = 0
    before = sample_process(target, exact_rss=True)
    start = monotonic()
    resume(target, folder)
    first_row = None
    import_elapsed = None

    while True:
        for peer in peers:
            peer.alive()
        tcp_peak = max(tcp_peak, established_to_peers(target, peer_ports))
        rows = row_count(target, folder)
        now = monotonic()
        if rows and first_row is None:
            first_row = now - start
        if import_elapsed is None and rows == len(expected) and placeholder_set(target) == markers:
            import_elapsed = now - start
            imported = sample_process(target, exact_rss=True)
        roster = target.http("GET", route + "/peers")["peers"]
        seen.update(row["id"] for row in roster if row.get("transport") == "tcp"
                    and row.get("lastseen") and row["id"] in peer_ids)
        if import_elapsed is not None and seen == peer_ids:
            break
        if now - start >= args.timeout:
            raise RuntimeError(f"Import/peer authentication timed out: {rows}/{len(expected)} entries, "
                               f"{len(seen)}/{len(peer_ids)} peers")
        sleep(args.sample_interval)
    settled = sample_process(target, exact_rss=True)
    settled_elapsed = monotonic() - start
    exact_history(target, folder, expected, markers)

    # Keep all peers connected and do not change share files. Sampling reads
    # procfs in the controller, rather than creating allocation-heavy API
    # file-list requests during the measurement window.
    idle_before = sample_process(target, exact_rss=True)
    idle_start = monotonic()
    checkpoints = []
    for seconds in args.idle_seconds:
        while monotonic() - idle_start < seconds:
            for peer in peers:
                peer.alive()
            target.alive()
            tcp_peak = max(tcp_peak, established_to_peers(target, peer_ports))
            sleep(min(args.sample_interval, max(0, idle_start + seconds - monotonic())))
        sample = sample_process(target, exact_rss=True)
        checkpoints.append({"requested_idle_seconds": seconds,
                            "elapsed_idle_seconds": round(monotonic() - idle_start, 3), **sample,
                            "idle_cpu_seconds": round(sample["cpu_seconds"] - idle_before["cpu_seconds"], 3)})
    exact_history(target, folder, expected, markers)
    # Content verification is deliberately after idle samples. No data
    # download is used to inflate or reset the measured idle statistics.
    file, = [item for item in target.http("GET", route + "/files")["files"] if item["path"] == "keep"]
    target.http("PATCH", route + f"/files/{file['id']}", {"download": True})
    dest = target.share / "keep"
    digest = sha256((peers[0].share / "keep").read_bytes()).digest()
    wait_for("on-demand content integrity", args.timeout,
             lambda: dest.is_file() and sha256(dest.read_bytes()).digest() == digest)
    if signed_index(target, folder) != expected:
        raise RuntimeError("Signed history changed after on-demand download")
    target.stop()
    if target.process.returncode != 0:
        raise RuntimeError("Receiver did not shut down cleanly")
    return {"allocator": "jemalloc" if library else "glibc", "trial": label,
            "tombstones": args.entries, "live_entries": args.live_entries,
            "authenticated_tcp_peer_ids_count": len(seen),
            "sampled_peak_simultaneous_established_outbound_tcp": tcp_peak,
            "first_row_seconds": round(first_row, 3), "import_complete_seconds": round(import_elapsed, 3),
            "all_peers_seen_seconds": round(settled_elapsed, 3),
            "pre_import": before, "import_complete": imported, "all_peers_seen": settled,
            "idle_start": idle_before,
            "import_cpu_seconds": round(imported["cpu_seconds"] - before["cpu_seconds"], 3),
            "import_write_bytes": imported["storage_write_bytes"] - before["storage_write_bytes"],
            "idle": checkpoints, "signed_history_verified": True, "download_verified": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Absolute dynamically linked Rust release executable")
    parser.add_argument("--jemalloc-library", type=Path, required=True,
                        help="Absolute path of a trusted installed jemalloc shared library; never downloaded by this script")
    parser.add_argument("--jemalloc-conf", default=DEFAULT_CONF)
    parser.add_argument("--entries", type=int, default=20000)
    parser.add_argument("--live-entries", type=int, default=66)
    parser.add_argument("--peers", type=int, default=10, help="Owner plus independently seeded helpers (1–16)")
    parser.add_argument("--idle-seconds", type=float, nargs="+", default=[0, 600, 3600],
                        help="Ascending checkpoints, measured from the same idle start")
    parser.add_argument("--repeats", type=int, default=1,
                        help="Paired trials; reverse allocator order every other repetition")
    parser.add_argument("--sample-interval", type=float, default=0.25)
    parser.add_argument("--timeout", type=float, default=1800, help="Per-phase timeout")
    parser.add_argument("--work-dir", type=Path, default=None)
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or not os.confstr("CS_GNU_LIBC_VERSION"):
        parser.error("This comparison requires Linux glibc and /proc")
    if not args.binary.is_absolute() or not args.jemalloc_library.is_absolute():
        parser.error("Use absolute paths to the trusted executable and installed shared library")
    binary, library = args.binary.resolve(), args.jemalloc_library.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK) or not library.is_file():
        parser.error("Missing executable or library")
    if re.search(r"[:\s]", str(library)):
        parser.error("LD_PRELOAD library path cannot contain a colon or whitespace")
    if (min(args.entries, args.live_entries, args.repeats) <= 0 or not 1 <= args.peers <= 16
            or not all(0 <= x < float("inf") for x in args.idle_seconds)
            or args.idle_seconds != sorted(set(args.idle_seconds))
            or not 0 < args.sample_interval < float("inf") or not 0 < args.timeout < float("inf")):
        parser.error("Invalid sizes, peer count, checkpoints, sample interval or timeout")
    baseline, candidate = allocator_command(binary), allocator_command(binary, library, args.jemalloc_conf)
    print(json.dumps({"kind": "environment", "glibc": os.confstr("CS_GNU_LIBC_VERSION"),
                      "kernel": platform.release(), "architecture": platform.machine(),
                      "cpu_count": os.cpu_count(), "binary_size_bytes": binary.stat().st_size,
                      "binary_sha256": file_sha256(binary), "jemalloc_library_size_bytes": library.stat().st_size,
                      "jemalloc_library_sha256": file_sha256(library),
                      "jemalloc_version": jemalloc_version(library, args.jemalloc_conf),
                      "jemalloc_conf": args.jemalloc_conf, "malloc_arena_max": 2,
                      "glibc_bindings": allocator_bindings(baseline, binary),
                      "jemalloc_bindings": allocator_bindings(candidate, binary, library),
                      "folder_rescan_interval": 600, "sample_interval": args.sample_interval}), flush=True)
    with TemporaryDirectory(prefix="rustle-allocator-", dir=args.work_dir) as work:
        root = Path(work).resolve()
        with ExitStack() as stack:
            ports = allocate_ports(2 * (args.peers + args.repeats * 2))
            pairs = list(zip(ports[::2], ports[1::2]))
            peers, identities, key, expected, markers = prepare_peers(stack, root, baseline, pairs, args)
            n = args.peers
            for repetition in range(args.repeats):
                order = [(baseline, None), (candidate, library)]
                if repetition % 2:
                    order.reverse()
                for command, selected in order:
                    label = f"trial-{repetition + 1}-" + ("jemalloc" if selected else "glibc")
                    with ExitStack() as trial_stack:
                        result = trial(trial_stack, root, command, pairs[n], peers, identities, key,
                                       expected, markers, selected, args, label)
                    print(json.dumps({"kind": "result", **result}), flush=True)
                    n += 1


if __name__ == "__main__":
    main()
