# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.daemon import Node
from rustle_sync.index import Folder, publication_acl
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store


class PosixAclPublicationTests(unittest.TestCase):
    def test_scanned_versions_emit_full_acl_inside_metadata_when_enabled(self):
        for encrypted in (False, True):
            for enabled in (False, True):
                with self.subTest(encrypted=encrypted, enabled=enabled), TemporaryDirectory() as tmp:
                    root = Path(tmp) / "share"
                    root.mkdir()
                    (root / "child").mkdir()
                    file = root / "note"
                    file.write_bytes(b"outgoing metadata")
                    file.chmod(0o640)
                    key = StandardKey.generate(version=3 if encrypted else 2, encrypted=encrypted)
                    config = FolderConfig("fixture", key.key.decode(), "share", str(root))
                    store = Store(Path(tmp) / "state")
                    try:
                        store.put_folder(config)
                        folder = Folder(config, store, b"P" * 20, publish_posix_acl=enabled)
                        folder.scan()
                        wire = folder.records[folder.wire_path((b"note",))].entry[b"main"]
                        logical = folder.logical_main(wire)
                        child = folder.records[folder.wire_path((b"child",))].entry[b"main"]
                        self.assertNotIn(b"acl", folder.logical_main(child))
                        if encrypted:
                            self.assertNotIn(b"acl", wire)
                        if enabled:
                            acl, = logical[b"acl"]
                            self.assertEqual(set(acl), {b"type", b"perm", b"uid", b"gid", b"un", b"gn"})
                            self.assertEqual(acl[b"type"], 0)
                            self.assertEqual(acl[b"perm"], 0o640)
                            self.assertEqual((acl[b"uid"], acl[b"gid"]), (file.stat().st_uid, file.stat().st_gid))
                            self.assertTrue(acl[b"un"])
                            self.assertTrue(acl[b"gn"])
                        else:
                            self.assertNotIn(b"acl", logical)
                    finally:
                        store.close()

    def test_missing_local_name_omits_entire_acl(self):
        with patch("rustle_sync.index.pwd.getpwuid", side_effect=KeyError):
            self.assertIsNone(publication_acl(os.stat(__file__)))

    def test_node_rejects_invalid_mode_types_and_values(self):
        for mode in (False, 1.0, "2", None, 3, -1):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "posix_fs_acl_mode"):
                Node(None, {"posix_fs_acl_mode": mode})
