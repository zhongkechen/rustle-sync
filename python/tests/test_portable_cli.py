# SPDX-License-Identifier: MPL-2.0

"""Verify the standalone CLI metadata and resource bootstrap on any platform."""

from importlib.resources import files
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from rustle_sync import __version__


ROOT = Path(__file__).resolve().parents[2]
COMMANDS = ("hub", "serve", "cli", "decrypt", "migrate")


class PortableCliTests(unittest.TestCase):
    def run_cli(self, *args, cwd):
        return subprocess.run(
            [sys.executable, "-m", "rustle_sync", *args],
            cwd=cwd, text=True, capture_output=True,
        )

    def test_cli_version_and_subcommand_help_outside_checkout(self):
        with TemporaryDirectory() as work:
            result = self.run_cli("--version", cwd=work)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f"rustle-sync {__version__}\n", ""))
            result = self.run_cli("--help", cwd=work)
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            for command in COMMANDS:
                with self.subTest(command=command):
                    self.assertIn(command, result.stdout)
                    subcommand = self.run_cli(command, "--help", cwd=work)
                    self.assertEqual((subcommand.returncode, subcommand.stderr), (0, ""))
                    self.assertIn(f"rustle-sync {command}", subcommand.stdout)

    def test_bootstrap_does_not_load_sync_modules(self):
        # Block the actual implementation imports, not just fcntl. A passing
        # config/help command must not depend on any sync runtime module.
        probe = """
import importlib.abc
import runpy
import sys

class NoRuntime(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith("rustle_sync.") and fullname not in (
            "rustle_sync.__main__", "rustle_sync.startup_config",
        ):
            raise AssertionError("Unexpected runtime import: " + fullname)

sys.meta_path.insert(0, NoRuntime())
sys.argv = sys.argv[1:]
runpy.run_module("rustle_sync", run_name="__main__")
"""
        with TemporaryDirectory() as work:
            config = Path(work) / "config.json"
            config.write_text('// a comment\n{"listening_port": 41000}', encoding="utf-8")
            for args in (
                ("--version",), ("--help",), *((command, "--help") for command in COMMANDS),
                ("serve", "--dump-sample-config"),
                ("serve", "--config", str(config), "--print-config"),
            ):
                with self.subTest(args=args):
                    result = subprocess.run(
                        [sys.executable, "-c", probe, "rustle-sync", *args],
                        cwd=work, text=True, capture_output=True,
                    )
                    self.assertEqual((result.returncode, result.stderr), (0, ""))
                    if "--print-config" in args:
                        self.assertEqual(json.loads(result.stdout), {"listening_port": 41000})

    def test_unavailable_windows_commands_fail_before_runtime_or_file_access(self):
        # On the native runner use the real Windows CLI. On Unix exercise only
        # the explicit platform diagnostic branch, not Windows sync behavior.
        probe = """
import sys
from unittest.mock import patch
from rustle_sync.__main__ import main

sys.argv = sys.argv[1:]
with patch("rustle_sync._is_windows", return_value=True):
    main()
"""
        with TemporaryDirectory() as work:
            root = Path(work)
            for args in (
                ("serve", "--storage", "state"),
                ("hub",),
                ("cli", "--peer", "127.0.0.1:1", "--key-file", "missing.key", "list"),
                ("decrypt", "--key-file", "missing.key", "db", "folder", "output"),
                ("migrate", "source", "output"),
            ):
                with self.subTest(args=args):
                    if sys.platform == "win32":
                        result = self.run_cli(*args, cwd=work)
                    else:
                        result = subprocess.run(
                            [sys.executable, "-c", probe, "rustle-sync", *args],
                            cwd=work, text=True, capture_output=True,
                        )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("Native Windows sync operations are not supported yet", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(list(root.iterdir()), [])

    def test_package_resources_match_canonical_bytes(self):
        resources = ROOT / "resources"
        package = files("rustle_sync")
        expected = {
            "state_schema.sql": resources / "sql/storage-v1.sql",
            "ffdhe2048.pem": resources / "tls/ffdhe2048.pem",
        }
        expected.update({f"assets/{path.name}": path for path in (resources / "assets").iterdir() if path.is_file()})
        self.assertIn("assets/index.html", expected)
        for name, path in expected.items():
            with self.subTest(name=name):
                self.assertEqual(package.joinpath(name).read_bytes(), path.read_bytes())
