# SPDX-License-Identifier: MPL-2.0

"""Shared Windows server-path vectors: lexical policy, not native I/O."""

import json
from pathlib import Path
import unittest

from rustle_sync.windows_paths import windows_display_path, windows_server_path


class WindowsServerPathTests(unittest.TestCase):
    def test_shared_vectors(self):
        fixture = Path(__file__).resolve().parents[2] / "resources/test-vectors/windows-server-paths.json"
        cases = json.loads(fixture.read_text(encoding="utf-8"))
        for kind, parser in (("input", windows_server_path), ("display", windows_display_path)):
            for case in cases[kind]:
                with self.subTest(kind=kind, case=case["label"]):
                    if case["output"] is None:
                        with self.assertRaises(ValueError):
                            parser(case["input"])
                    else:
                        actual = parser(case["input"])
                        self.assertEqual(actual, case["output"])
                        self.assertEqual(windows_server_path(actual), actual)

    def test_invalid_unicode_input(self):
        with self.assertRaises(ValueError):
            windows_server_path("C:\\unpaired-\ud800")
