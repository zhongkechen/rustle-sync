# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from rustle_sync.root_identity import RootIdentity, root_identity, _parse_volume_attributes


class RootIdentityTests(unittest.TestCase):
    def test_root_continuity_requires_stable_volume_and_inode(self):
        before = RootIdentity((10, 123), "01" * 16)
        current = RootIdentity((20, 123), "01" * 16)
        self.assertTrue(before.accepts(current))
        self.assertNotEqual(before, current)
        for bad in (RootIdentity((20, 123), "02" * 16), RootIdentity((20, 123)),
                    RootIdentity((10, 123), "02" * 16), RootIdentity((20, 124), "01" * 16)):
            self.assertFalse(before.accepts(bad))
        legacy = RootIdentity((10, 123))
        self.assertTrue(legacy.accepts(before))
        self.assertFalse(legacy.accepts(current))
        self.assertEqual(RootIdentity.from_config({"root_identity": [10, 123]}), legacy)
        self.assertEqual(RootIdentity.from_config(
            {"root_identity": [10, 123], "root_volume_uuid": "01" * 16}), before)
        for invalid in ({"root_volume_uuid": "01" * 16},
                        {"root_identity": [10, 123], "root_volume_uuid": "00" * 16},
                        {"root_identity": [10, 123], "root_volume_uuid": None},
                        {"root_identity": [True, 123]}):
            with self.assertRaises(ValueError):
                RootIdentity.from_config(invalid)

    def test_volume_response_requires_returned_uuid_and_apfs(self):
        buffer = bytearray(256)
        struct.pack_into("=III", buffer, 0, 56, 0x80000000, 0x00140000)
        buffer[24:40] = bytes([3]) * 16
        struct.pack_into("=iI", buffer, 40, 8, 5)
        buffer[48:53] = b"apfs\0"
        self.assertEqual(_parse_volume_attributes(buffer), "03" * 16)
        for offset, patch in ((48, b"nfsx\0"), (24, bytes(16)),
                              (8, struct.pack("=I", 0x00100000)),
                              (40, struct.pack("=i", -1))):
            invalid = buffer.copy()
            invalid[offset:offset+len(patch)] = patch
            self.assertIsNone(_parse_volume_attributes(invalid))
        self.assertIsNone(_parse_volume_attributes(buffer[:49]))

    def test_observation_rejects_missing_and_symlink_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            observation = root_identity(root)
            status = os.stat(root)
            self.assertEqual(observation.pair, (status.st_dev, status.st_ino))
            self.assertEqual(observation, root_identity(root))
            link = Path(tmp) / "link"
            link.symlink_to(root, target_is_directory=True)
            for bad in (link, Path(tmp) / "missing"):
                with self.assertRaisesRegex(OSError, "restore the original mount"):
                    root_identity(bad)
            if sys.platform == "darwin":
                self.assertRegex(observation.volume_uuid or "", r"^[0-9a-f]{32}$")
                child = root / "child"
                child.mkdir()
                child_observation = root_identity(child)
                self.assertEqual(observation.volume_uuid, child_observation.volume_uuid)
                self.assertNotEqual(observation.pair[1], child_observation.pair[1])
            else:
                self.assertIsNone(observation.volume_uuid)
