# SPDX-License-Identifier: MPL-2.0

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.store import Store
from rustle_sync.volume_key import VolumeKey


def vector():
    root = Path(__file__).resolve().parents[2]
    payload = (root / "resources/vectors/volume-key-v1.json").read_text(encoding="ascii")
    return {key: bytes.fromhex(value) for key, value in json.loads(payload).items()}


class VolumeKeyTests(unittest.TestCase):
    def test_shared_unlock_vector_and_roles(self):
        fixture = vector()
        for recovery, role in ((False, "primary"), (True, "recovery")):
            key = VolumeKey.unlock(fixture["header"], fixture[role], recovery=recovery)
            self.assertEqual(key.volume_id, fixture["volume_id"])
            self.assertEqual(key.database_key(), fixture["database"])
            self.assertEqual(key.files_key(), fixture["files"])
        with self.assertRaisesRegex(ValueError, "authenticate"):
            VolumeKey.unlock(fixture["header"], fixture["recovery"])

    def test_rewrap_has_fresh_nonce_and_old_key_cannot_open(self):
        fixture = vector()
        original = VolumeKey.unlock(fixture["header"], fixture["primary"])
        rotated = original.wrap(fixture["recovery"])
        self.assertNotEqual(rotated, original.wrap(fixture["recovery"]))
        with self.assertRaisesRegex(ValueError, "authenticate"):
            VolumeKey.unlock(rotated, fixture["primary"])
        with self.assertRaisesRegex(ValueError, "absent"):
            VolumeKey.unlock(rotated, fixture["recovery"], recovery=True)
        opened = VolumeKey.unlock(rotated, fixture["recovery"])
        self.assertEqual(opened.database_key(), fixture["database"])
        self.assertEqual(opened.files_key(), fixture["files"])
        with self.assertRaisesRegex(ValueError, "distinct"):
            original.wrap(fixture["primary"], fixture["primary"])

    def test_reject_tampering_and_noncanonical_headers(self):
        fixture = vector()
        header = fixture["header"]
        bad = [header[:-1], header + b"\0", header[:9] + b"\1" + header[10:87]]
        for index in (0, 7, 8, 10, 26, 27, 39, 86, 87):
            changed = bytearray(header)
            changed[index] ^= 1
            bad.append(bytes(changed))
        for encoded in bad:
            with self.subTest(length=len(encoded)), self.assertRaises(ValueError):
                VolumeKey.unlock(encoded, fixture["primary"])
        with self.assertRaisesRegex(ValueError, "authenticate"):
            changed = header[:-1] + bytes([header[-1] ^ 1])
            VolumeKey.unlock(changed, fixture["recovery"], recovery=True)

    def test_plain_store_will_not_create_database_under_volume_marker(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "volume.key"
            marker.symlink_to("missing-key")
            with self.assertRaisesRegex(RuntimeError, "Protected volume"):
                Store(root)
            self.assertFalse((root / "rustle-sync.sqlite3").exists())
            self.assertTrue(marker.is_symlink())
