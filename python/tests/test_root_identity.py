# SPDX-License-Identifier: MPL-2.0

import os
import json
from contextlib import closing
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from rustle_sync.root_identity import (
    RootIdentity, _parse_volume_attributes, ensure_root_marker, is_numeric_folder_id, root_identity,
)
from rustle_sync.codec import encode
from rustle_sync.store import Store


class RootIdentityTests(unittest.TestCase):
    def test_root_continuity_requires_stable_volume_and_inode(self):
        before = RootIdentity((10, 123), "01" * 16, "03" * 32)
        current = RootIdentity((20, 123), "01" * 16, "03" * 32)
        self.assertTrue(before.accepts(current))
        self.assertNotEqual(before, current)
        for bad in (RootIdentity((20, 123), "02" * 16, before.marker),
                    RootIdentity((20, 123), None, before.marker),
                    RootIdentity((10, 123), "02" * 16, before.marker),
                    RootIdentity((20, 124), "01" * 16, before.marker),
                    RootIdentity(before.pair, before.volume_uuid),
                    RootIdentity(before.pair, before.volume_uuid, "04" * 32)):
            self.assertFalse(before.accepts(bad))
        legacy_uuid = RootIdentity(before.pair, before.volume_uuid)
        self.assertFalse(legacy_uuid.accepts(current))
        self.assertTrue(legacy_uuid.accepts(before))
        sub1 = "0500000000000000" + "01" * 16
        sub2 = "0600000000000000" + "02" * 16
        self.assertFalse(RootIdentity(before.pair, before.volume_uuid, before.marker, sub1).accepts(
            RootIdentity(before.pair, before.volume_uuid, before.marker, sub2)))
        legacy = RootIdentity((10, 123))
        self.assertTrue(legacy.accepts(before))
        self.assertFalse(legacy.accepts(current))
        self.assertEqual(RootIdentity.from_config({"root_identity": [10, 123]}), legacy)
        self.assertEqual(RootIdentity.from_config(
            {"root_identity": [10, 123], "root_volume_uuid": "01" * 16, "root_id_hash": "03" * 32}), before)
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
            elif sys.platform != "linux":
                self.assertIsNone(observation.volume_uuid)


    def test_atomic_rebase_keeps_signed_rows_and_other_fields(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Store(Path(tmp))) as store:
            before = RootIdentity((10, 123), "01" * 16, "03" * 32)
            after = RootIdentity((20, 123), "01" * 16, "03" * 32)
            config = {"root_identity": [10, 123], "root_volume_uuid": before.volume_uuid, "root_id_hash": before.marker,
                      "other": "untouched"}
            # The storage boundary treats the signed bytes as opaque. E2E
            # coverage below it exercises actual signature preservation.
            entry, info = b"signed manifest fixture", b"piece info fixture"
            stamps = {
                b"a-file": [10, 5, 99, 1000, 2000],
                b"b-nested": [42, 6, 100, 1001, 2002],
                b"c-dir": [10, 7, 16877],
                b"d-attribute": [b"xattr", 10, 8, b"12345678901234567890"],
                b"z-malformed": [10, 2],
            }
            with store.transaction() as db:
                db.execute("INSERT INTO folders VALUES (?, ?)", ("share", json.dumps(config)))
                db.executemany("INSERT INTO files VALUES (?, ?, ?, ?, ?)", (
                    ("share", path, entry, encode(stamp), info) for path, stamp in stamps.items()
                ))
                db.execute("INSERT INTO partial_files VALUES (?, ?, ?, ?, ?)",
                           ("share", b"pending", entry, info, encode([10, 9, 55, 1003, 2004])))

            def snapshot():
                with store.transaction() as db:
                    return (
                        db.execute("SELECT path, entry, stamp, info FROM files ORDER BY path").fetchall(),
                        db.execute("SELECT path, entry, baseline, info FROM partial_files").fetchall(),
                        db.execute("SELECT config FROM folders WHERE id='share'").fetchone()[0],
                    )

            original = snapshot()
            with self.assertRaises(ValueError):
                store.bind_root_identity("share", after)
            self.assertEqual(snapshot(), original)
            with self.assertRaises(OSError):
                store.bind_root_identity("share", RootIdentity((20, 123), "02" * 16))
            self.assertEqual(snapshot(), original)
            with store.transaction() as db:
                db.execute("DELETE FROM files WHERE folder=? AND path=?", ("share", b"z-malformed"))
            store.bind_root_identity("share", after)
            files, partials, updated_config = snapshot()
            expected = (
                (b"a-file", [20, 5, 99, 1000, 2000]),
                (b"b-nested", [42, 6, 100, 1001, 2002]),
                (b"c-dir", [20, 7, 16877]),
                (b"d-attribute", [b"xattr", 20, 8, b"12345678901234567890"]),
            )
            self.assertEqual(files, [(path, entry, encode(stamp), info) for path, stamp in expected])
            self.assertEqual(partials, [(b"pending", entry, encode([20, 9, 55, 1003, 2004]), info)])
            self.assertEqual(RootIdentity.from_config(json.loads(updated_config)), after)
            self.assertEqual(json.loads(updated_config)["other"], "untouched")

    def test_numeric_folder_id_and_atomic_marker_creation(self):
        self.assertTrue(is_numeric_folder_id("0"))
        self.assertTrue(is_numeric_folder_id("12345"))
        self.assertTrue(is_numeric_folder_id(str(-(2**63))))
        for bad in ("", "--1", "+1", "01", " 1", str(2**63), str(-(2**63) - 1), "__master__", "job:abc"):
            self.assertFalse(is_numeric_folder_id(bad), bad)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "share"
            root.mkdir()
            share = b"s" * 20
            initial = root_identity(root)
            bound = ensure_root_marker(root, initial, share, "1001")
            marker = root / ".sync" / "ID"
            self.assertEqual(marker.read_bytes(), share + (1001).to_bytes(8, "little", signed=True))
            self.assertIsNotNone(bound.marker)
            # No leftover temporary marker files.
            self.assertEqual(sorted(p.name for p in (root / ".sync").iterdir()), ["ID"])
            # First-time binding with a different local folder ID for the same
            # share accepts the existing marker without overwriting it.
            existing = root_identity(root)
            rebound = ensure_root_marker(root, existing, share, "2002")
            self.assertEqual(rebound.marker, bound.marker)
            self.assertEqual(marker.read_bytes(), share + (1001).to_bytes(8, "little", signed=True))
            # A different share's marker is rejected.
            with self.assertRaises(OSError):
                ensure_root_marker(root, existing, b"x" * 20, "2002")
            # Symlink .sync/ID is rejected.
            marker.unlink()
            outside = Path(tmp) / "outside"
            outside.write_bytes(share + (1001).to_bytes(8, "little", signed=True))
            marker.symlink_to(outside)
            with self.assertRaises(OSError):
                root_identity(root)

    def test_f_share_reconnect_with_unstamped_records_rebinds(self):
        from rustle_sync.index import Folder
        from rustle_sync.protocol import StandardKey
        from rustle_sync.store import FolderConfig
        rw = StandardKey.generate(encrypted=True)
        f_key = rw.encrypt_key
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            share = Path(tmp) / "share"
            state.mkdir()
            share.mkdir()
            with closing(Store(state)) as store:
                cfg = FolderConfig("12345", f_key, "f-share", str(share))
                store.put_folder(cfg)
                folder = Folder(cfg, store, b"\x01" * 20)
                folder.scan()
                # Simulate disconnect/reconnect: signed tombstone remains with stamp=None,
                # while root identity fields are cleared.
                with store.transaction() as db:
                    raw = json.loads(db.execute("SELECT config FROM folders WHERE id='12345'").fetchone()[0])
                    for field in ("root_identity", "root_volume_uuid", "root_id_hash", "root_subvolume"):
                        raw.pop(field, None)
                    db.execute("UPDATE folders SET config=? WHERE id='12345'", (json.dumps(raw),))
                    db.execute("INSERT INTO files VALUES (?, ?, ?, NULL, NULL)",
                               ("12345", b"tomb", b"opaque-entry"))
                folder.records = {b"tomb": type("Rec", (), {"entry": {b"main": {b"state": 2, b"type": 1, b"path": [b"tomb"]}}, "stamp": None, "info": None})()}
                folder.scan()
                rebound = store.root_identity("12345")
                self.assertIsNotNone(rebound)
                self.assertIsNotNone(rebound.marker)
