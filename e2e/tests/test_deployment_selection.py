# SPDX-License-Identifier: MPL-2.0

"""The deployment selection must not impersonate an ordinary peer pair."""

from pathlib import Path
import subprocess
import sys
import unittest


RUN = Path(__file__).resolve().parents[1] / "run.py"
CASE = "test_ab_stopped_volume_round_trip"


class DeploymentSelectionTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(RUN), *args],
                              capture_output=True, text=True, timeout=20)

    def test_deployment_selects_handoff_without_changing_wire_profiles(self):
        for profile in ("v2", "v3", "all"):
            with self.subTest(profile=profile):
                normal = self.run_cli("--profile", profile, "--list")
                self.assertEqual(normal.returncode, 0, normal.stderr)
                self.assertNotIn(CASE, normal.stdout.splitlines())
                deployment = self.run_cli("--profile", profile, "--deployment-checks", "--list")
                self.assertEqual(deployment.returncode, 0, deployment.stderr)
                self.assertEqual(deployment.stdout.splitlines(), [CASE])

    def test_deployment_requires_two_distinct_explicit_targets(self):
        adapter = "rustle_adapter:RustleAdapter"
        common = ("--deployment-checks", "--target-adapter", adapter,
                  "--peer-adapter", adapter, "--target-command", sys.executable,
                  "--peer-command", sys.executable)
        missing = self.run_cli(*common)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("two explicit target executables", missing.stderr)
        same = self.run_cli(*common, "--alternate-target-command", sys.executable)
        self.assertNotEqual(same.returncode, 0)
        self.assertIn("distinct target executables", same.stderr)

    def test_alternate_target_command_cannot_change_wire_case_selection(self):
        result = self.run_cli("--alternate-target-command", sys.executable, "--list")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires --deployment-checks", result.stderr)
