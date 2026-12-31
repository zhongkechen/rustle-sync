# SPDX-License-Identifier: MPL-2.0

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from browser_helpers import find_browser, requires_browser
    from fixtures import DaemonTestCase
    from profiles import requires_version
    from run import main
    from sync_scenarios import wait_for
    from wait_policy import quiet_window, wait_limit


class RunnerOptionTests(unittest.TestCase):
    def test_explicit_wait_options_reach_both_workflow_and_catalog(self):
        observed = []

        class Workflow(DaemonTestCase):
            @requires_version("v2", feature="sync")
            def test_add_share_workflow(self):
                # The policy must reach waits called by a workflow or its helper.
                # An already-expired check must not sleep or retry.
                with patch("sync_scenarios.time.monotonic", side_effect=[0, 80]), \
                        patch("sync_scenarios.time.sleep") as sleep:
                    with self.assertRaisesRegex(RuntimeError, "Timed out waiting"):
                        wait_for("fixture", 80, lambda: False)
                    sleep.assert_not_called()
                observed.append(("workflow", wait_limit(80), wait_limit(10), quiet_window(3)))

        def catalog(cases, specs, *, timeout, quiet_time, logs):
            observed.append(("catalog", timeout, quiet_time))
            return unittest.TestSuite()

        adapter = "rustle_adapter:RustleAdapter"
        with patch("run.select_workflows", return_value=[Workflow("test_add_share_workflow")]), \
                patch("test_catalog.build_cli_suite", side_effect=catalog), redirect_stderr(StringIO()):
            self.assertEqual(main(["--case", "test_add_share_workflow",
                                   "--case", "ab-read-write-peer-creates",
                                   "--target-adapter", adapter, "--peer-adapter", adapter,
                                   "--timeout", "12.5", "--quiet-time", "2.5"]), 0)

        self.assertEqual(observed, [("catalog", 12.5, 2.5), ("workflow", 80, 12.5, 2.5)])
        self.assertEqual((wait_limit(80), quiet_window(3)), (80, 3))

    def test_inherited_workflow_defaults_are_unchanged_without_flags(self):
        class Workflow(DaemonTestCase):
            @requires_version("v2", feature="sync")
            def test_workflow_defaults(self):
                self.assertEqual(wait_limit(10), 10)
                self.assertEqual(quiet_window(1), 1)

        adapter = "rustle_adapter:RustleAdapter"
        with patch("run.select_workflows", return_value=[Workflow("test_workflow_defaults")]), \
                redirect_stderr(StringIO()):
            self.assertEqual(main(["--case", "test_workflow_defaults",
                                   "--target-adapter", adapter, "--peer-adapter", adapter]), 0)


class BrowserPrerequisiteTests(unittest.TestCase):
    def test_chrome_on_path_without_chromium_passes_case_gate(self):
        executables = {"google-chrome": "/fixture/google-chrome", "node": "/fixture/node"}

        @requires_browser
        @requires_version("v3", feature="web")
        def browser_case(case):
            return find_browser()

        with patch("browser_helpers.sys.platform", "linux"), \
                patch("browser_helpers.shutil.which", side_effect=executables.get):
            self.assertEqual(browser_case(self), "/fixture/google-chrome")
            self.assertEqual((browser_case.minimum_version, browser_case.feature), ("v3", "web"))

    def test_standard_macos_app_bundle_passes_case_gate(self):
        executable = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        with patch("browser_helpers.sys.platform", "darwin"), \
                patch("browser_helpers.os.path.isfile", side_effect=lambda path: path == executable), \
                patch("browser_helpers.os.access", return_value=True), \
                patch("browser_helpers.os.path.realpath", side_effect=lambda path: path), \
                patch("browser_helpers.shutil.which", return_value=None):
            self.assertEqual(find_browser(), executable)

    def test_windows_edge_installation_outside_path(self):
        executable = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        with patch("browser_helpers.sys.platform", "win32"), patch(
            "browser_helpers.os.environ", {"ProgramFiles(x86)": r"C:\Program Files (x86)"}
        ), patch("browser_helpers.shutil.which", return_value=None), patch(
            "browser_helpers.os.path.isfile", side_effect=lambda path: path == executable
        ), patch("browser_helpers.os.access", return_value=True):
            self.assertEqual(find_browser(), executable)

    def test_missing_browser_reports_an_explicit_skip(self):
        @requires_browser
        def browser_case(case):
            self.fail("Browser workflow must not start without a browser")

        with patch("browser_helpers.sys.platform", "linux"), \
                patch("browser_helpers.shutil.which", return_value=None), \
                self.assertRaisesRegex(unittest.SkipTest, "Chromium or Google Chrome"):
            browser_case(self)
