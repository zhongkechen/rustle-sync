# SPDX-License-Identifier: MPL-2.0

from collections import deque
import ctypes
from pathlib import Path
import os
import struct
from tempfile import TemporaryDirectory
from threading import Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rustle_sync import diagnostics


def sampler(directory):
    diag = diagnostics.Diagnostics.__new__(diagnostics.Diagnostics)
    diag.store = SimpleNamespace(directory=directory)
    diag.stats_lock = Lock()
    diag.samples = deque()
    diag.previous = None
    return diag


class DiskIOTests(unittest.TestCase):
    def test_native_counters_and_rate_shape(self):
        with TemporaryDirectory() as directory:
            diag = sampler(directory)
            diag.sample_metrics()
            with (Path(directory) / "fixture").open("w+b") as stream:
                stream.write(b"x" * 65536)
                stream.flush()
                os.fsync(stream.fileno())
                stream.seek(0)
                stream.read()
            diag.sample_metrics()

        first, second = diag.metrics()["samples"]
        self.assertEqual(set(second), {
            "time", "cpu_percent", "disk_read_bps", "disk_write_bps",
            "disk_used_bytes", "disk_total_bytes",
        })
        for key in ("disk_read_bps", "disk_write_bps"):
            self.assertIsNone(first[key])
            self.assertIsInstance(second[key], int)
            self.assertGreaterEqual(second[key], 0)

    def test_darwin_disk_byte_deltas_reach_metrics_with_correct_field_order(self):
        # rusage_info_v2 is a 16-byte UUID followed by sixteen preceding
        # uint64 counters and then the read/write byte counters. Populate the
        # native layout, not Python's ctypes attributes, to catch offset bugs.
        snapshots = iter(((4096, 8192), (8192, 16384)))

        def fake_proc_pid_rusage(pid, flavor, output):
            self.assertEqual((pid, flavor), (os.getpid(), 2))
            payload = struct.pack("=16x18Q", *range(1, 17), *next(snapshots))
            self.assertEqual(ctypes.sizeof(diagnostics._DarwinRusageV2), len(payload))
            ctypes.memmove(output, payload, len(payload))
            return 0

        clock = SimpleNamespace(
            monotonic=iter((10.0, 12.0)).__next__,
            process_time=lambda: 0.0,
            time=lambda: 0.0,
        )
        with TemporaryDirectory() as directory, patch.object(
            diagnostics, "sys", SimpleNamespace(platform="darwin"),
        ), patch.object(
            diagnostics, "_darwin_rusage", return_value=fake_proc_pid_rusage,
        ), patch.object(diagnostics, "time", clock):
            diag = sampler(directory)
            diag.sample_metrics()
            diag.sample_metrics()

        first, second = diag.metrics()["samples"]
        self.assertIsNone(first["disk_read_bps"])
        self.assertIsNone(first["disk_write_bps"])
        self.assertEqual(second["disk_read_bps"], 2048)
        self.assertEqual(second["disk_write_bps"], 4096)

    def test_unavailable_sample_requires_new_baseline(self):
        with TemporaryDirectory() as directory, patch.object(
            diagnostics, "_process_disk_bytes",
            side_effect=[(1, 1), (None, None), (100, 100), (150, 160)],
        ):
            diag = sampler(directory)
            for _ in range(4):
                diag.sample_metrics()
        for index, sample in enumerate(diag.metrics()["samples"]):
            for key in ("disk_read_bps", "disk_write_bps"):
                if index < 3:
                    self.assertIsNone(sample[key])
                else:
                    self.assertGreaterEqual(sample[key], 0)
