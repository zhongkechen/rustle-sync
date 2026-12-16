# SPDX-License-Identifier: MPL-2.0

from collections import deque
from pathlib import Path
import os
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
