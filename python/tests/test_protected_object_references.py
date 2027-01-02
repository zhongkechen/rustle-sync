# SPDX-License-Identifier: MPL-2.0

import json
from pathlib import Path
import unittest

from rustle_sync.protected_object import decode_parts, encode_parts


class ProtectedObjectReferenceTests(unittest.TestCase):
    def test_format_part_count_limit(self):
        parts = [(bytes(32), bytes(32), 1)] * 65535
        raw = encode_parts(parts, 65536)
        self.assertEqual(decode_parts(raw, 65536), parts)
        with self.assertRaises(ValueError):
            encode_parts(parts + parts[:1], 65536)

    def test_shared_parts_bytes(self):
        path = Path(__file__).resolve().parents[2] / "resources/vectors/protected-object-references.json"
        for name, encoded, limit, lengths in json.loads(path.read_text(encoding="utf-8")):
            with self.subTest(name=name):
                raw = bytes.fromhex(encoded)
                if lengths is None:
                    with self.assertRaises(ValueError):
                        decode_parts(raw, limit)
                    continue
                parts = decode_parts(raw, limit)
                self.assertEqual([part[2] for part in parts], lengths)
                self.assertEqual(encode_parts(parts, limit), raw)
                if name == "ordered-boundary":
                    self.assertEqual(parts[0][:2], (bytes([1]) * 32, bytes([255]) * 32))
                    self.assertEqual(parts[1][:2], (bytes([3]) * 32, bytes([4]) * 32))

    def test_shared_object_reference_records(self):
        from rustle_sync.protected_object import decode_reference_record, encode_reference_record

        path = Path(__file__).resolve().parents[2] / "resources/vectors/protected-object-reference-records.json"
        for name, encoded, limit, lengths in json.loads(path.read_text(encoding="utf-8")):
            with self.subTest(name=name):
                raw = bytes.fromhex(encoded)
                if lengths is None:
                    with self.assertRaises(ValueError):
                        decode_reference_record(raw, limit)
                    continue
                parts = decode_reference_record(raw, limit)
                self.assertEqual([part[2] for part in parts], lengths)
                self.assertEqual(encode_reference_record(parts, limit), raw)
