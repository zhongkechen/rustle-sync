# SPDX-License-Identifier: MPL-2.0
"""Offline checks for the hosted service integration harness."""
import os
import subprocess
import unittest
from unittest.mock import patch

import verify_formula_lifecycle as lifecycle


class FormulaLifecycleTests(unittest.TestCase):
    def test_requires_ci(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "disposable hosted"):
                lifecycle.run()

    def test_requires_fresh_state(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as root:
            prefix = Path(root)
            config = prefix / "etc/rustle-sync-cli/config.json"
            config.parent.mkdir(parents=True)
            config.write_text("{}")
            (prefix / "var/rustle-sync-cli").mkdir(parents=True)
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": root}, clear=True):
                with patch.object(subprocess, "check_output", return_value=root), \
                     patch.object(lifecycle, "brew") as brew:
                    with self.assertRaisesRegex(RuntimeError, "fresh formula"):
                        lifecycle.run()
                    brew.assert_not_called()
            self.assertEqual(config.read_text(), "{}")

    def test_missing_user_service_manager_is_explicit(self):
        with patch.object(lifecycle.platform, "system", return_value="Linux"), \
             patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
            self.assertFalse(lifecycle.service_available())
            self.assertEqual(run.call_args.args[0], ["systemctl", "--user", "show-environment"])

    def test_distinct_ports(self):
        first, second = lifecycle.port_pair()
        self.assertNotEqual(first, second)
        self.assertGreater(first, 0)
        self.assertGreater(second, 0)
