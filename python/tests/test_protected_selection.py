# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path
from unittest import TestCase

from rustle_sync.protected_selection import decode_selection_path, encode_selection_path, read_selection


class ProtectedSelectionTests(TestCase):
    def test_shared_raw_path_vectors(self):
        vectors = json.loads((Path(__file__).resolve().parents[2] /
                              "resources/vectors/protected-selection-paths.json").read_text())
        for vector in vectors["valid"]:
            with self.subTest(vector=vector):
                raw = bytes(vector["bytes"])
                self.assertEqual(encode_selection_path(raw), vector["stored"])
                self.assertEqual(decode_selection_path(vector["stored"]), raw)
        for value in vectors["invalid"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                decode_selection_path(value)
        for value in vectors["invalid_arrays"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                read_selection({"selected": value}, "selected")
        self.assertEqual(read_selection({}, "excluded"), [])
