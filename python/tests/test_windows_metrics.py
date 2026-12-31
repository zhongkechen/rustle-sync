# SPDX-License-Identifier: MPL-2.0
"""Platform-independent counter semantics and actual native Win32 probes."""

from collections import deque
import ctypes
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Lock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rustle_sync import diagnostics, windows_metrics
from rustle_sync.bandwidth import RateLimiter


def sampler(directory):
    diag = diagnostics.Diagnostics.__new__(diagnostics.Diagnostics)
    diag.store = SimpleNamespace(directory=directory)
    diag.node = SimpleNamespace(upload=RateLimiter(), download=RateLimiter())
    diag.stats_lock = Lock()
    diag.samples = deque()
    diag.previous = None
    return diag


class MetricSemanticsTests(unittest.TestCase):
    def test_windows_counter_layout_and_failures(self):
        def cpu_times(_handle, _creation, _exit, kernel, user):
            # FILETIME has low/high 32-bit words, ticks in 100 ns.
            ctypes.memmove(kernel, struct.pack("=II", 10_000_000, 1), 8)
            ctypes.memmove(user, struct.pack("=II", 20_000_000, 0), 8)
            return 1

        def io_counters(_handle, output):
            ctypes.memmove(output, struct.pack("=6Q", 1, 2, 3, 4096, 8192, 6), 48)
            return 1

        def capacity(path, available, total, all_free):
            self.assertIsInstance(path, str)
            self.assertIsNone(all_free)
            ctypes.memmove(available, struct.pack("=Q", 2**40), 8)
            ctypes.memmove(total, struct.pack("=Q", 2**41), 8)
            return 1

        kernel = SimpleNamespace(
            GetCurrentProcess=lambda: 1, GetProcessTimes=cpu_times,
            GetProcessIoCounters=io_counters, GetDiskFreeSpaceExW=capacity,
        )
        with TemporaryDirectory() as directory, patch.object(windows_metrics, "_kernel32", return_value=kernel):
            self.assertEqual(windows_metrics.process_cpu_seconds(), ((1 << 32) + 30_000_000) / 10_000_000)
            self.assertEqual(windows_metrics.process_disk_io(), (4096, 8192))
            self.assertEqual(windows_metrics.disk_capacity(directory), (2**41, 2**40, 2**40))
            self.assertIsNone(windows_metrics.disk_capacity(directory + "\x00other"))
            kernel.GetProcessTimes = kernel.GetProcessIoCounters = kernel.GetDiskFreeSpaceExW = lambda *args: 0
            self.assertIsNone(windows_metrics.process_cpu_seconds())
            self.assertEqual(windows_metrics.process_disk_io(), (None, None))
            self.assertIsNone(windows_metrics.disk_capacity(directory))

    def test_windows_sampling_null_baselines_and_nonnegative_deltas(self):
        clock = SimpleNamespace(monotonic=iter((1., 3., 5., 7., 9.)).__next__, time=lambda: 0)
        with TemporaryDirectory() as directory, patch.object(
            diagnostics, "sys", SimpleNamespace(platform="win32")
        ), patch.object(diagnostics, "time", clock), patch.object(
            windows_metrics, "process_cpu_seconds", side_effect=(1., 4., None, 10., 9.)
        ), patch.object(
            windows_metrics, "process_disk_io",
            side_effect=((1024, 1), (4096, 2), (None, None), (100, 100), (1, 1))
        ), patch.object(
            windows_metrics, "disk_capacity", side_effect=((10, 4, 6), (10, 4, 6), None, (10, 4, 6), (10, 4, 6))
        ):
            diag = sampler(directory)
            for _ in range(5):
                diag.sample_metrics()
        samples = diag.metrics()["samples"]
        self.assertEqual([s["cpu_percent"] for s in samples], [None, 150., None, None, 0.])
        self.assertEqual([s["disk_read_bps"] for s in samples], [None, 1536, None, None, 0])
        self.assertEqual(samples[-1]["disk_write_bps"], 0)
        self.assertEqual(samples[2]["disk_total_bytes"], None)
        self.assertEqual(samples[2]["disk_used_bytes"], None)
        self.assertEqual(samples[2]["upload_bps"], 0)
        self.assertEqual(samples[4]["disk_total_bytes"], 10)
        self.assertEqual(samples[4]["disk_used_bytes"], 4)


if sys.platform == "win32":
    class NativeWindowsTests(unittest.TestCase):
        def test_native_process_and_capacity_used_by_sampler(self):
            with TemporaryDirectory(prefix="rustle-metrics-文件-") as directory:
                capacity = windows_metrics.disk_capacity(directory)
                total, used, available = capacity
                self.assertGreater(total, 0)
                self.assertEqual(total, used + available)
                self.assertIsNone(windows_metrics.disk_capacity(Path(directory) / "missing"))
                diag = sampler(directory)
                diag.sample_metrics()
                read, written = windows_metrics.process_disk_io()
                cpu = windows_metrics.process_cpu_seconds()
                payload = b"x" * (256 * 1024)
                with (Path(directory) / "fixture").open("w+b", buffering=0) as stream:
                    self.assertEqual(stream.write(payload), len(payload))
                    os.fsync(stream.fileno())
                    stream.seek(0)
                    self.assertEqual(stream.read(), payload)
                new_read, new_written = windows_metrics.process_disk_io()
                self.assertGreaterEqual(new_read - read, len(payload))
                self.assertGreaterEqual(new_written - written, len(payload))
                deadline = time.monotonic() + 0.3
                value = 7
                while time.monotonic() < deadline:
                    for _ in range(1000):
                        value = (value * 17 + 3) & 0xFFFFFFFF
                self.assertGreater(windows_metrics.process_cpu_seconds(), cpu)
                diag.sample_metrics()
                first, second = diag.metrics()["samples"]
                for key in ("cpu_percent", "disk_read_bps", "disk_write_bps"):
                    self.assertIsNone(first[key])
                    self.assertGreater(second[key], 0)
                self.assertEqual(second["disk_total_bytes"], total)
                self.assertGreaterEqual(second["disk_used_bytes"], 0)
                print("Windows native diagnostic probe: CPU advanced, read/write deltas >= 256 KiB, capacity consistent")


if __name__ == "__main__":
    unittest.main()
