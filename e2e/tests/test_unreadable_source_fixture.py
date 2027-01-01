# SPDX-License-Identifier: MPL-2.0

from contextlib import redirect_stderr
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from client_adapters import TargetAdapter
    from reporting import UNREADABLE_SOURCE_PRECONDITION, render_summary
    from run import main
    from test_file_permissions import source_is_unreadable


class UnreadableSourceFixtureTests(unittest.TestCase):
    def test_probe_requires_permission_denial(self):
        with patch.object(Path, "open", return_value=BytesIO(b"nonempty")):
            self.assertFalse(source_is_unreadable(Path("source")))
        with patch.object(Path, "open", side_effect=PermissionError()):
            self.assertTrue(source_is_unreadable(Path("source")))
        with patch.object(Path, "open", side_effect=FileNotFoundError()):
            with self.assertRaises(FileNotFoundError):
                source_is_unreadable(Path("source"))

    def test_readable_mode_zero_fails_selection_and_records_prerequisite(self):
        name = "test_unreadable_source_is_not_published_when_target_cannot_read_it"
        with TemporaryDirectory() as tmp:
            report = Path(tmp) / "result.json"
            with (patch("test_file_permissions.source_is_unreadable", return_value=False),
                  patch.object(TargetAdapter, "start",
                               side_effect=AssertionError("must establish precondition before launch")),
                  redirect_stderr(StringIO()) as output):
                status = main(["--target-adapter", "rustle_adapter:RustleAdapter",
                               "--peer-adapter", "rustle_adapter:RustleAdapter",
                               "--case", name, "--report-json", str(report)])
            self.assertEqual(status, 1)
            self.assertIn(UNREADABLE_SOURCE_PRECONDITION, output.getvalue())
            details = json.loads(report.read_text())
            [row] = details["cases"]
            self.assertEqual(row["result"], "skipped")
            self.assertEqual(row["precondition"], UNREADABLE_SOURCE_PRECONDITION)
            self.assertIn("unprivileged runner", render_summary(details))
