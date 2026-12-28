# SPDX-License-Identifier: MPL-2.0

"""Exercise the runner in fresh interpreters, including the macOS spawn path."""

from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    import run
    from fixtures import DaemonTestCase
    from profiles import requires_version
    from rustle_adapter import RustleAdapter
    from sync_scenarios import wait_for
    from wait_policy import quiet_window


class WorkerProbe(DaemonTestCase):
    # These are selected explicitly in the subprocess below, never discovered
    # as product tests or run in the parent unit test process.
    @requires_version("v2", feature="sync")
    def check_overlap(self):
        self.assertEqual(quiet_window(5), 2)
        ports = [port for pair in self.ports for port in pair]
        Path(f"{os.getpid()}.ports").write_text(json.dumps(ports))
        wait_for("two live workers", 5, lambda: len(list(Path.cwd().glob("*.ports"))) == 2)

    check_second = check_overlap

    @requires_version("v2", feature="sync")
    def check_isolation(self):
        self.assertTrue(self.root.is_dir())
        self.assertNotIn("rustle_sync", sys.modules)

    @requires_version("v2", feature="sync")
    def check_skip(self):
        self.skipTest("private skip reason")

    @requires_version("v2", feature="sync")
    def check_failure(self):
        self.fail("private failure reason")

    @requires_version("v2", feature="sync")
    def check_crash(self):
        self.doCleanups()
        os._exit(7)


class ParallelRunnerTests(unittest.TestCase):
    def run_cases(self, *names, expected):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            adapter = "rustle_adapter:RustleAdapter"
            process = subprocess.run([
                sys.executable, "-c", """
import run
import sys
from test_parallel_runner import WorkerProbe
names = sys.argv[1].split()
run.select_workflows = lambda profile: [WorkerProbe(name) for name in names]
sys.exit(run.main(sys.argv[2:]))
""", " ".join(names), "--jobs", "2", "--case", "check_*", "--quiet-time", "2",
                "--target-adapter", adapter, "--peer-adapter", adapter,
                "--report-json", "cases.json", "--verbose",
            ], cwd=path, env={**os.environ, "PYTHONPATH": os.pathsep.join(map(str, (DIR, DIR / "tests")))},
                capture_output=True, text=True, timeout=20)
            self.assertEqual(process.returncode, expected, process.stderr)
            report = (path / "cases.json").read_text()
            self.assertNotIn("private", report)
            rows = json.loads(report)["cases"]
            self.assertEqual([row["name"] for row in rows], sorted(names))
            if not expected:
                ports = [json.loads(file.read_text()) for file in path.glob("*.ports")]
                self.assertEqual(len(ports), 2)
                self.assertTrue(set(ports[0]).isdisjoint(ports[1]))
                self.assertTrue(all(row["duration_seconds"] >= 0 for row in rows))
            return [row["result"] for row in rows]

    def test_two_processes_overlap_and_preserve_selection_order(self):
        results = self.run_cases("check_second", "check_overlap", "check_isolation", expected=0)
        self.assertEqual(results, ["passed"] * 3)

    def test_failure_and_skip_independently_fail_the_run(self):
        self.assertEqual(self.run_cases("check_skip", "check_isolation", expected=1), ["passed", "skipped"])
        self.assertEqual(self.run_cases("check_failure", "check_isolation", expected=1), ["failed", "passed"])

    def test_worker_exit_does_not_lose_other_results(self):
        results = self.run_cases("check_crash", "check_isolation", expected=1)
        self.assertEqual(results, ["error", "passed"])

    def test_jobs_must_be_positive(self):
        result = subprocess.run([sys.executable, str(DIR / "run.py"), "--jobs", "0", "--list"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--jobs must be positive", result.stderr)

    def test_fixed_port_adapter_requires_serial_execution(self):
        adapter = "rustle_adapter:RustleAdapter"
        with patch.object(RustleAdapter, "required_lan_port", 3838), redirect_stderr(StringIO()) as log, \
                self.assertRaises(SystemExit) as error:
            run.main(["--jobs", "2", "--feature", "discovery",
                      "--target-adapter", adapter, "--peer-adapter", adapter])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("fixed LAN port", log.getvalue())
