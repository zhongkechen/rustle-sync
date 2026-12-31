# SPDX-License-Identifier: MPL-2.0
"""Bounded, local management diagnostics; never log request bodies or secrets."""

from collections import deque
import ctypes
from functools import lru_cache
import os
import sys
import json
import sqlite3
from importlib.resources import files as package_files
from pathlib import Path
from shutil import disk_usage
from threading import BoundedSemaphore, Condition, Lock
import time

from . import windows_metrics


MAX_EVENTS = 4096
MAX_AGE = 7 * 86400
EVENT_TYPES = {"management", "folder", "file", "alert", "system"}
PREFERENCES = {
    "dlrate": ("integer", -1, "Download limit in KiB/s; -1 is unlimited"),
    "ulrate": ("integer", -1, "Upload limit in KiB/s; -1 is unlimited"),
    "sync_trash_ttl": ("integer", 30, "Days to retain folder archives; 0 disables expiration"),
    "defaultsynclevel": ("enum", 0, "Default My Devices sync mode"),
    "share_file_ttl": ("integer", 259200, "Default one-time transfer expiry in seconds"),
}


def integer(params, name, default, low, high):
    result = int(params.get(name, default))
    if not low <= result <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return result


def preferences(current, query=""):
    query = query.casefold()
    return {"preferences": [
        {"name": name, "type": kind, "default": default, "value": current[name], "description": description,
         **({"choices": [0, 1, 2]} if kind == "enum" else {})}
        for name, (kind, default, description) in PREFERENCES.items()
        if not query or query in (name + " " + description).casefold()
    ]}


class _DarwinRusageV2(ctypes.Structure):
    # Darwin's sys/resource.h: UUID, 16 uint64 counters, then disk byte counters.
    _fields_ = [
        ("uuid", ctypes.c_uint8 * 16),
        ("preceding_counters", ctypes.c_uint64 * 16),
        ("disk_read_bytes", ctypes.c_uint64),
        ("disk_write_bytes", ctypes.c_uint64),
    ]


@lru_cache(maxsize=1)
def _darwin_rusage():
    try:
        function = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage
    except (AttributeError, OSError):
        return None
    function.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)
    function.restype = ctypes.c_int
    return function


def _process_disk_bytes():
    if sys.platform == "win32":
        return windows_metrics.process_disk_io()
    if sys.platform == "darwin":
        function = _darwin_rusage()
        if function is not None:
            counters = _DarwinRusageV2()
            if function(os.getpid(), 2, ctypes.byref(counters)) == 0:  # RUSAGE_INFO_V2
                return counters.disk_read_bytes, counters.disk_write_bytes
        return None, None
    if sys.platform != "linux":
        return None, None
    try:
        fields = dict(line.split(": ", 1) for line in Path("/proc/self/io").read_text().splitlines())
    except (OSError, ValueError):
        return None, None

    def counter(name):
        try:
            return int(fields[name])
        except (KeyError, ValueError):
            return None

    return counter("read_bytes"), counter("write_bytes")


def _process_cpu_seconds():
    if sys.platform == "win32":
        return windows_metrics.process_cpu_seconds()
    return time.process_time()


def _disk_capacity(path):
    if sys.platform == "win32":
        return windows_metrics.disk_capacity(path)
    usage = disk_usage(path)
    return usage.total, usage.used, usage.free


def _counter_rate(new, old, duration):
    if new is None or old is None:
        return None
    return max(0, new - old) / duration


class Diagnostics:
    def __init__(self, node):
        self.node = node
        self.store = node.store
        self.changed = Condition()
        self.waiters = BoundedSemaphore(8)
        self.stats_lock = Lock()
        self.samples = deque(maxlen=180)
        self.previous = None
        self.reset_stats()
        sql = package_files(__package__).joinpath("state_schema.sql").read_text(encoding="utf-8")
        tables = sql.split("-- BEGIN diagnostic tables", 1)[1].split("-- END diagnostic tables", 1)[0]
        with self.store.transaction() as db:
            db.executescript(tables)

    def _insert(self, db, kind, message, *, folder=None, level="info", unread=False):
        now = int(time.time())
        db.execute("INSERT INTO diagnostic_events(time,kind,level,folder,message,unread) VALUES (?,?,?,?,?,?)",
                   (now, kind, level, folder, message[:512], int(unread)))
        db.execute("DELETE FROM diagnostic_events WHERE time < ? OR id <= "
                   "(SELECT MAX(id) FROM diagnostic_events) - ?", (now - MAX_AGE, MAX_EVENTS))

    def record(self, kind, message, *, folder=None, level="info", unread=False):
        with self.changed:
            with self.store.transaction() as db:
                self._insert(db, kind, message, folder=folder, level=level, unread=unread)
            self.changed.notify_all()

    def safe_record(self, kind, message, **fields):
        try:
            self.record(kind, message, **fields)
        except (OSError, sqlite3.Error):
            # Diagnostics must never turn a completed file operation into a failure.
            pass

    def journal(self, params, *, events=False, notifications=False):
        limit = integer(params, "limit", 100, 1, 1000)
        after = integer(params, "after", 0, 0, 2**63 - 1)
        timeout = integer(params, "timeout", 0, 0, 25) if events else 0
        since = integer(params, "since", 0, 0, 2**63 - 1)
        until = integer(params, "until", 2**63 - 1, since, 2**63 - 1)
        kind, level = params.get("kind"), params.get("level")
        folder, query = params.get("folder"), str(params.get("q", "")).casefold()
        if kind and kind not in EVENT_TYPES or level and level not in ("info", "warning", "error"):
            raise ValueError("Unknown event kind or level")
        if len(query) > 128:
            raise ValueError("Search must be at most 128 characters")
        if timeout and not self.waiters.acquire(blocking=False):
            from .daemon import ManagementError
            raise ManagementError("Too many event waiters", status=429)
        try:
            deadline = time.monotonic() + timeout
            with self.changed:
                while True:
                    with self.store.transaction() as db:
                        latest = db.execute("SELECT seq FROM sqlite_sequence WHERE name='diagnostic_events'").fetchone()
                        floor = db.execute("SELECT MIN(id) FROM diagnostic_events").fetchone()[0]
                        latest = latest[0] if latest else 0
                        cursor = 0 if after > latest else after
                        rows = db.execute(
                            "SELECT id,time,kind,level,folder,message,unread FROM diagnostic_events "
                            "WHERE id>? AND time BETWEEN ? AND ? ORDER BY id", (cursor, since, until)
                        ).fetchall()
                    truncated = bool(after and (after > latest or after < (floor or latest + 1) - 1))
                    selected = [
                        {"id": i, "time": stamp, "kind": k, "level": severity, "folder": fid,
                         "message": message, "unread": bool(unread)}
                        for i, stamp, k, severity, fid, message, unread in rows
                        if (not kind or k == kind) and (not level or severity == level)
                        and (not folder or fid == folder) and (not query or query in message.casefold())
                        and (not notifications or unread)
                    ]
                    if selected or truncated or time.monotonic() >= deadline or self.node.stopping.is_set():
                        if events:
                            batch = selected[:limit]
                            more = len(selected) > limit
                            return {"events": batch, "next": batch[-1]["id"] if more else latest,
                                    "has_more": more, "truncated": truncated}
                        if str(params.get("order", "")) != "1":
                            selected.reverse()
                        return {"notifications" if notifications else "history": selected[:limit],
                                "has_more": len(selected) > limit}
                    self.changed.wait(min(0.5, max(0, deadline - time.monotonic())))
        finally:
            if timeout:
                self.waiters.release()

    def mark_read(self, event_id):
        with self.store.transaction() as db:
            found = db.execute("UPDATE diagnostic_events SET unread=0 WHERE id=?", (event_id,)).rowcount
        return bool(found)

    def alerts(self):
        with self.store.transaction() as db:
            return [{"id": fid, "folder": fid, "message": msg, "first_seen": first, "last_seen": last,
                     "acknowledged": bool(ack), "severity": "error"}
                    for fid, msg, first, last, ack in db.execute(
                        "SELECT folder,message,first_seen,last_seen,acknowledged FROM diagnostic_alerts ORDER BY first_seen"
                    )]

    def acknowledge(self, folder):
        with self.store.transaction() as db:
            return bool(db.execute("UPDATE diagnostic_alerts SET acknowledged=1 WHERE folder=?", (folder,)).rowcount)

    def prune(self, params):
        before = integer(params, "before", 0, 1, int(time.time()) + 1)
        with self.changed:
            with self.store.transaction() as db:
                count = db.execute("DELETE FROM diagnostic_events WHERE time<?", (before,)).rowcount
            self.changed.notify_all()
        return {"removed": count}

    def reset_stats(self):
        with self.stats_lock:
            self.node.upload.statistics(reset=True)
            self.node.download.statistics(reset=True)
            self.session = {"since": int(time.time()), "completed_tunnels": 0, "completed_outbound_tunnels": 0,
                            "compressed_tx_raw_bytes": 0, "compressed_tx_wire_bytes": 0,
                            "outbound_contacts": dict.fromkeys((
                                "direct_attempts", "direct_failures", "direct_reconciled",
                                "direct_skipped", "relay_attempts", "relay_deferrals",
                                "worker_threads",
                            ), 0)}

    def count_direct(self, outcome):
        with self.stats_lock:
            counters = self.session["outbound_contacts"]
            if outcome != "skipped":
                counters["direct_attempts"] += 1
            counters["direct_" + outcome] += 1

    def count_relay(self, attempted):
        with self.stats_lock:
            self.session["outbound_contacts"]["relay_attempts" if attempted else "relay_deferrals"] += 1

    def count_outbound_worker(self):
        with self.stats_lock:
            self.session["outbound_contacts"]["worker_threads"] += 1

    def tunnel_completed(self, tunnel, *, incoming):
        with self.stats_lock:
            self.session["completed_tunnels"] += 1
            if not incoming:
                self.session["completed_outbound_tunnels"] += 1
            self.session["compressed_tx_raw_bytes"] += tunnel.compressed_tx_raw_bytes
            self.session["compressed_tx_wire_bytes"] += tunnel.compressed_tx_wire_bytes

    def _traffic_statistics(self, reset=False):
        up = self.node.upload.statistics(reset=reset)
        down = self.node.download.statistics(reset=reset)
        return {name: {"up": up[i], "down": down[i]}
                for i, name in enumerate(("max_speed", "transferred", "total_transferred"))}

    def traffic_statistics(self, *, reset=False):
        with self.stats_lock:
            return self._traffic_statistics(reset)

    def statistics(self):
        with self.stats_lock:
            return {**self.session, "outbound_contacts": self.session["outbound_contacts"].copy(),
                    **self._traffic_statistics()}

    def metrics(self):
        with self.stats_lock:
            return {"interval_seconds": 5, "samples": list(self.samples)}

    def sample_metrics(self):
        now, cpu = time.monotonic(), _process_cpu_seconds()
        usage = _disk_capacity(self.store.directory)
        read, written = _process_disk_bytes()
        up, down = self.node.upload.statistics()[2], self.node.download.statistics()[2]
        with self.stats_lock:
            point = {"time": int(time.time()), "disk_used_bytes": usage[1] if usage else None,
                     "disk_total_bytes": usage[0] if usage else None,
                     "cpu_percent": None, "disk_read_bps": None, "disk_write_bps": None,
                     "download_bps": None, "upload_bps": None}
            if self.previous is not None:
                old, old_cpu, old_rd, old_wr, old_up, old_down = self.previous
                duration = max(0.001, now - old)
                point["upload_bps"] = int(max(0, up - old_up) / duration)
                point["download_bps"] = int(max(0, down - old_down) / duration)
                cpu_rate = _counter_rate(cpu, old_cpu, duration)
                if cpu_rate is not None:
                    point["cpu_percent"] = round(100 * cpu_rate, 2)
                read_rate = _counter_rate(read, old_rd, duration)
                write_rate = _counter_rate(written, old_wr, duration)
                if read_rate is not None:
                    point["disk_read_bps"] = round(read_rate)
                if write_rate is not None:
                    point["disk_write_bps"] = round(write_rate)
            self.samples.append(point)
            self.previous = now, cpu, read, written, up, down

    def chart(self, params):
        kind = integer(params, "type", -1, 0, 2)
        start = integer(params, "from", -1, 0, 2**63 - 1)
        end = integer(params, "to", -1, start, 2**63 - 1)
        field = ("cpu_percent", "download_bps", "upload_bps")[kind]
        with self.stats_lock:
            return [{"time": p["time"], "value": p[field]} for p in self.samples
                    if start <= p["time"] <= end and p[field] is not None]

    def disks(self):
        # One row per accessible filesystem, with capacity for this process.
        with self.node.lock:
            paths = [str(self.store.directory)] + sorted(
                folder.config.path for folder in self.node.folders.values() if folder.config.path)
        rows = {}
        for path in paths:
            try:
                device = os.stat(path).st_dev
                usage = _disk_capacity(path)
            except OSError:
                continue
            if usage is None:
                continue
            rows.setdefault(device, {"id": str(device), "path": path, "total": usage[0],
                                     "used": usage[1], "free": usage[2]})
        return [rows[k] for k in sorted(rows)]

    def performance_warnings(self):
        return [{"id": disk["id"], "path": disk["path"], "message": "No available disk space"}
                for disk in self.disks() if disk["free"] == 0]

    def sample_alerts(self):
        with self.node.lock:
            folders = list(self.node.folders.values())
        active = {}
        for folder in folders:
            with folder.lock:
                if folder.error and folder.config.path and not folder.config.paused:
                    active[folder.config.id] = str(folder.error)[:512]
        now = int(time.time())
        with self.changed:
            with self.store.transaction() as db:
                db.execute("DELETE FROM diagnostic_events WHERE time < ?", (now - MAX_AGE,))
                known = dict(db.execute("SELECT folder,message FROM diagnostic_alerts"))
                for folder, msg in active.items():
                    if known.get(folder) != msg:
                        db.execute("INSERT OR REPLACE INTO diagnostic_alerts VALUES (?,?,?,?,0)",
                                   (folder, msg, now, now))
                        self._insert(db, "alert", msg, folder=folder, level="error", unread=True)
                    else:
                        db.execute("UPDATE diagnostic_alerts SET last_seen=? WHERE folder=?", (now, folder))
                for folder in known.keys() - active.keys():
                    db.execute("DELETE FROM diagnostic_alerts WHERE folder=?", (folder,))
                    self._insert(db, "alert", "Folder alert cleared", folder=folder, unread=True)
            if known != active:
                self.changed.notify_all()

    def run(self):
        self.safe_record("system", "Diagnostics started")
        while not self.node.stopping.is_set():
            try:
                self.sample_metrics()
                self.sample_alerts()
            except (OSError, sqlite3.Error):
                pass
            self.node.stopping.wait(5)
