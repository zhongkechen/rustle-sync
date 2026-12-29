# SPDX-License-Identifier: MPL-2.0
"""Offline checks for the hosted service integration harness."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch

import verify_formula_lifecycle as lifecycle


class FormulaLifecycleTests(unittest.TestCase):
    def test_requires_hosted_ci(self):
        for env in ({"GITHUB_ACTIONS": "false"},
                    {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": "/unused", "RUNNER_ENVIRONMENT": "self-hosted"}):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True), \
                    patch.object(subprocess, "check_output") as command:
                with self.assertRaisesRegex(RuntimeError, "disposable hosted"):
                    lifecycle.run()
                command.assert_not_called()

    def test_refuses_existing_state_or_edited_config_before_start(self):
        with tempfile.TemporaryDirectory() as root:
            prefix = Path(root)
            config = prefix / "etc/rustle-sync-cli/config.json"
            config.parent.mkdir(parents=True)
            config.write_text('{"custom": true}')
            env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": root}
            with patch.dict(os.environ, env, clear=True), \
                    patch.object(subprocess, "check_output", return_value=root), \
                    patch.object(lifecycle, "brew") as brew:
                with self.assertRaisesRegex(RuntimeError, "non-default"):
                    lifecycle.run()
                (prefix / "var/rustle-sync-cli").mkdir(parents=True)
                with self.assertRaisesRegex(RuntimeError, "fresh formula"):
                    lifecycle.run()
                brew.assert_not_called()
            self.assertEqual(config.read_text(), '{"custom": true}')

    def test_missing_user_service_manager_is_explicit(self):
        with patch.object(lifecycle.platform, "system", return_value="Linux"), \
                patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
            self.assertFalse(lifecycle.service_available())
            self.assertEqual(run.call_args.args[0], ["systemctl", "--user", "show-environment"])
            run.side_effect = FileNotFoundError
            self.assertFalse(lifecycle.service_available())

    def test_detects_registered_but_stopped_service(self):
        output = '[{"running":false,"loaded":false,"registered":true,"pid":null}]'
        with patch.object(subprocess, "check_output", return_value=output):
            with self.assertRaisesRegex(RuntimeError, "registered"):
                lifecycle.check_inactive()

    def test_rejects_noop_restart_and_missing_pid(self):
        for pid in (123, 0, None):
            with self.subTest(pid=pid), patch.object(lifecycle, "service_info",
                                                     return_value={"running": True, "pid": pid}):
                with self.assertRaisesRegex(RuntimeError, "new running service"):
                    lifecycle.running_pid(previous=123)

    def test_service_cleanup_on_failed_check(self):
        with patch.object(lifecycle, "brew") as brew:
            with self.assertRaisesRegex(RuntimeError, "failed check"):
                with lifecycle.started(True, None, None, None):
                    raise RuntimeError("failed check")
            self.assertEqual(brew.call_args_list, [
                call("services", "start", lifecycle.FORMULA),
                call("services", "stop", lifecycle.FORMULA),
            ])

    def test_distinct_ports(self):
        first, second = lifecycle.port_pair()
        self.assertNotEqual(first, second)
        self.assertGreater(first, 0)
        self.assertGreater(second, 0)

class ReleaseFixtureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.prefix = Path(temp.name) / "brew"
        (self.prefix / "var").mkdir(parents=True)
        self.tap = self.prefix / "tap"
        self.enterContext(patch.dict(os.environ, {
            "RUNNER_TEMP": temp.name, "GITHUB_RUN_ID": "42", "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "release", "RUNNER_ENVIRONMENT": "self-hosted",
            "HOME": temp.name,
        }))
        self.enterContext(patch("platform.system", return_value="Darwin"))
        self.enterContext(patch("platform.machine", return_value="arm64"))

    def test_release_requires_clean_exclusive_fixture(self):
        import runner_fixture as fixture
        config = self.prefix / "etc/rustle-sync-cli"
        config.parent.mkdir()
        config.symlink_to("missing")
        with self.assertRaisesRegex(RuntimeError, "Refusing"):
            fixture.prepare(self.prefix, self.tap)
        self.assertTrue(config.is_symlink())
        config.unlink()
        fixture.prepare(self.prefix, self.tap)
        with self.assertRaises(FileExistsError):
            fixture.prepare(self.prefix, self.tap)
        state = self.prefix / "var/rustle-sync-cli"
        state.mkdir()
        (state / "fixture").write_text("test")
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "other"}), self.assertRaises(RuntimeError):
            fixture.cleanup(self.prefix, self.tap)
        self.assertTrue(state.exists())
        fixture.cleanup(self.prefix, self.tap)
        self.assertFalse(state.exists())
        fixture.prepare(self.prefix, self.tap)
        fixture.cleanup(self.prefix, self.tap)

    def test_unreserved_release_cannot_start_service(self):
        with patch.object(subprocess, "check_output", return_value=str(self.prefix)), \
                self.assertRaisesRegex(RuntimeError, "No Homebrew fixture"):
            lifecycle.run()
