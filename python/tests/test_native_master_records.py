# SPDX-License-Identifier: MPL-2.0

"""Shared native My Devices record vectors, without performing synchronization."""

import json
from pathlib import Path
import unittest
import tempfile

from rustle_sync.native_master_records import (
    MAX_NATIVE_FOLDER_RECORD, NativeDeviceFolderRecord, NativeFolderRecord, read_native_inventory, publish_native_record, remove_native_record,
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

    def test_native_inventory_keeps_global_and_device_ids_distinct(self):
        peer = "A" * 32
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            modes = root / "devices" / peer / "folders"
            modes.mkdir(parents=True)
            for ident in (-3, 4):
                folder = root / "folders" / str(ident)
                folder.mkdir(parents=True)
                (folder / "info.dat").write_bytes(NativeFolderRecord(ident, 1700000000, b"Shared", b"A" * 33, False).to_bytes())
            (modes / "-3").write_bytes(NativeDeviceFolderRecord(-3, False, 2).to_bytes())
            records = read_native_inventory(root, peer)
            self.assertEqual(set(records), {-3, 4})
            self.assertFalse(records[-3][0].removed)
            self.assertFalse(records[-3][1].added)
            self.assertIsNone(records[4][1])
            # Incomplete and unsafe records cannot produce a partial inventory.
            (root / "folders" / "4" / "info.dat").unlink()
            with self.assertRaises(FileNotFoundError):
                read_native_inventory(root, peer)
            (root / "folders" / "4" / "info.dat").symlink_to(root / "folders" / "-3" / "info.dat")
            with self.assertRaises(OSError):
                read_native_inventory(root, peer)

    def test_inventory_entry_limit(self):
        from rustle_sync.native_master_records import MAX_NATIVE_FOLDER_INVENTORY
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folders = root / "folders"
            folders.mkdir()
            for ident in range(MAX_NATIVE_FOLDER_INVENTORY + 1):
                (folders / f"unknown-{ident}").touch()
            with self.assertRaises(ValueError):
                read_native_inventory(root, "A" * 32)

    def test_publication_preserves_global_and_local_removal(self):
        peer = "A" * 32
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = NativeFolderRecord(-3, 1700000000, b"Shared", b"A" * 33, False)
            device = NativeDeviceFolderRecord(-3, True, 2)
            self.assertTrue(publish_native_record(root, peer, record, device, create=True))
            self.assertFalse(publish_native_record(root, peer, record, device))
            self.assertTrue(publish_native_record(root, peer, record, NativeDeviceFolderRecord(-3, False, 2)))
            global_record, local_record = read_native_inventory(root, peer)[-3]
            self.assertFalse(global_record.removed)
            self.assertFalse(local_record.added)
            with self.assertRaises(ValueError):
                publish_native_record(root, peer, NativeFolderRecord(-3, 1700000000, b"Other", b"B" * 33, False), device)
            self.assertEqual(read_native_inventory(root, peer)[-3][0], record)
            self.assertTrue(remove_native_record(root, record))
            self.assertFalse(remove_native_record(root, record))
            removed, local = read_native_inventory(root, peer)[-3]
            self.assertTrue(removed.removed)
            self.assertFalse(local.added)
            with self.assertRaises(ValueError):
                publish_native_record(root, peer, record, device)
