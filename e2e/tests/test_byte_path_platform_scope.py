# SPDX-License-Identifier: MPL-2.0

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from fixtures import DaemonTestCase
    from profiles import requires_version
    from reporting import render_summary
    from run import main
    import test_byte_path_transfer as byte_paths


NAMES = (
    "test_non_utf8_filename_target_sends_and_deletes",
    "test_non_utf8_filename_target_receives_deletion",
)
ADAPTERS = ["--target-adapter", "rustle_adapter:RustleAdapter",
            "--peer-adapter", "rustle_adapter:RustleAdapter"]


class BytePathPlatformScopeTests(unittest.TestCase):
    def test_selected_names_remain_discoverable_on_other_platforms(self):
        with patch("run.host_platform", return_value="darwin"), redirect_stdout(StringIO()) as out:
            self.assertEqual(main(["--profile", "v2", "--list", "--case", "test_non_utf8_filename_*"]), 0)
            self.assertEqual(set(out.getvalue().splitlines()), {NAMES[0]})
        with patch("run.host_platform", return_value="darwin"), redirect_stdout(StringIO()) as out:
            self.assertEqual(main(["--profile", "rustle", "--list", "--case", "test_non_utf8_filename_*"]), 0)
            self.assertEqual(set(out.getvalue().splitlines()), set(NAMES))

    def test_explicit_unsupported_selection_does_not_pass(self):
        for jobs in ("1", "2"):
            with self.subTest(jobs=jobs), TemporaryDirectory() as tmp:
                path = Path(tmp) / "report.json"
                with (patch("run.host_platform", return_value="darwin"),
                      patch.object(byte_paths.BytePathTransferTests, "check_byte_path_transfer",
                                   side_effect=AssertionError("inapplicable test executed")),
                      redirect_stderr(StringIO()) as out):
                    result = main(ADAPTERS + ["--jobs", jobs, "--case", "test_non_utf8_filename_*",
                                             "--report-json", str(path)])
                self.assertEqual(result, 1)
                report = json.loads(path.read_text())
                self.assertEqual({row["name"]: row["result"] for row in report["cases"]},
                                 dict.fromkeys(NAMES, "not-applicable"))
                self.assertIn("not-applicable on darwin", out.getvalue())
                self.assertIn("Requires host platform: linux", render_summary(report))

    def test_full_run_platform_scope_preserves_other_cases(self):
        class ControlWorkflow(DaemonTestCase):
            @requires_version("v2", feature="metadata")
            def test_control(self):
                # Runner bookkeeping only, not a daemon assertion.
                self.assertIsNotNone(self.command)

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            cases = [byte_paths.BytePathTransferTests(name) for name in NAMES] + [ControlWorkflow("test_control")]
            with (patch("run.host_platform", return_value="darwin"),
                  patch("run.select_cases", return_value=()),
                  patch("run.select_workflows", return_value=cases),
                  patch.object(byte_paths.BytePathTransferTests, "check_byte_path_transfer",
                               side_effect=AssertionError("inapplicable test executed")),
                  redirect_stderr(StringIO())):
                result = main(ADAPTERS + ["--report-json", str(path)])
            self.assertEqual(result, 0)
            rows = json.loads(path.read_text())["cases"]
            self.assertEqual({row["name"]: row["result"] for row in rows},
                             {**dict.fromkeys(NAMES, "not-applicable"), "test_control": "passed"})
