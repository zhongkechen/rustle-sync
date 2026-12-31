# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from windows_mixed_run import ADAPTER, PAIRINGS, mixed_commands


class WindowsMixedPlanTests(unittest.TestCase):
    def test_two_real_mixed_direction_commands_preserve_spaces(self):
        rust = Path("fixture space/Rust/rustle-sync.exe")
        python = Path("fixture Unicode 测试/venv/Scripts/rustle-sync.exe")
        runner = python.with_name("python.exe")
        out = Path("separate reports")
        commands = mixed_commands(runner, rust, python, out)
        self.assertEqual(PAIRINGS, (("rust", "python"), ("python", "rust")))
        self.assertEqual(len(commands), 2)
        for cmd, target, peer, name in (
            (commands[0], rust, python, "rust-to-python"),
            (commands[1], python, rust, "python-to-rust"),
        ):
            self.assertEqual(cmd[0], str(runner))
            self.assertEqual(cmd[2:8], ["--jobs", "2", "--verbose", "--profile", "all", "--target-adapter"])
            self.assertEqual(cmd[8:11], [ADAPTER, "--peer-adapter", ADAPTER])
            self.assertEqual(cmd[11:], ["--target-command", str(target), "--peer-command", str(peer),
                                        "--report-json", str(out / f"e2e-{name}.json")])
            self.assertNotIn("--case", cmd)
