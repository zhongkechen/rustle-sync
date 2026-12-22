# SPDX-License-Identifier: MPL-2.0

"""Shared native My Devices record vectors, without performing synchronization."""

import json
from pathlib import Path
import unittest

from rustle_sync.native_master_records import (
    MAX_NATIVE_FOLDER_RECORD, NativeDeviceFolderRecord, NativeFolderRecord,
)


class NativeMasterRecordTests(unittest.TestCase):
    def test_shared_vectors(self):
        path = Path(__file__).resolve().parents[2] / "resources/test-vectors/native-master-records.json"
        for vector in json.loads(path.read_text()):
            with self.subTest(label=vector["label"]):
                data = bytes.fromhex(vector["record_hex"])
                cls = (NativeFolderRecord if vector["kind"] == "global"
                       else NativeDeviceFolderRecord)
                if not vector["valid"]:
                    with self.assertRaises(ValueError):
                        cls.parse(vector["component"], data)
                    continue
                parsed = cls.parse(vector["component"], data)
                self.assertEqual(str(parsed.ident), vector["component"])
                if isinstance(parsed, NativeFolderRecord):
                    self.assertEqual(parsed.removed, vector["flag"])
                    self.assertEqual(parsed.create_time, vector["create_time"])
                    self.assertEqual(parsed.name.hex(), vector["name_hex"])
                    self.assertEqual(parsed.secret[:1].decode("ascii"), vector["key_kind"])
                else:
                    self.assertEqual(parsed.added, vector["flag"])
                    self.assertEqual(parsed.mode, vector["mode"])
                # Avoid showing raw keys in the test runner on a failure.
                self.assertTrue(parsed.to_bytes() == data)

    def test_record_size_is_bounded(self):
        for cls in (NativeFolderRecord, NativeDeviceFolderRecord):
            with self.assertRaises(ValueError):
                cls.parse("1", b"0" * (MAX_NATIVE_FOLDER_RECORD + 1))

    def test_local_removal_is_not_a_global_tombstone(self):
        from rustle_sync.codec import encode
        device = NativeDeviceFolderRecord.parse("1", encode({b"id": 1, b"mode": 2, b"added": 0}))
        self.assertFalse(device.added)
        with self.assertRaises(ValueError):
            NativeFolderRecord.parse("1", device.to_bytes())
