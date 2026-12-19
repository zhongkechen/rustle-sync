# SPDX-License-Identifier: MPL-2.0

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.daemon import Node
from rustle_sync.index import Folder
from rustle_sync.posix_acl import publication_acl
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store


class PosixAclPublicationTests(unittest.TestCase):
    def test_scanned_versions_emit_full_acl_inside_metadata_when_enabled(self):
        for encrypted in (False, True):
            for mode in (0, 1, 2):
                with self.subTest(encrypted=encrypted, mode=mode), TemporaryDirectory() as tmp:
                    root = Path(tmp) / "share"
                    root.mkdir()
                    (root / "child").mkdir()
                    (root / "child").chmod(0o750)
                    file = root / "note"
                    file.write_bytes(b"outgoing metadata")
                    file.chmod(0o640)
                    key = StandardKey.generate(version=3 if encrypted else 2, encrypted=encrypted)
                    config = FolderConfig("fixture", key.key.decode(), "share", str(root))
                    store = Store(Path(tmp) / "state")
                    try:
                        store.put_folder(config)
                        folder = Folder(config, store, b"P" * 20, posix_fs_acl_mode=mode)
                        folder.scan()
                        wire = folder.records[folder.wire_path((b"note",))].entry[b"main"]
                        logical = folder.logical_main(wire)
                        child = folder.records[folder.wire_path((b"child",))].entry[b"main"]
                        if encrypted:
                            self.assertNotIn(b"acl", wire)
                            self.assertNotIn(b"acl", child)
                        if mode:
                            self.assertEqual(folder.logical_main(child)[b"acl"][0][b"perm"], 0o750)
                            acl, = logical[b"acl"]
                            self.assertEqual(set(acl), {b"type", b"perm", b"uid", b"gid", b"un", b"gn"})
                            self.assertEqual(acl[b"type"], 0)
                            self.assertEqual(acl[b"perm"], 0o640)
                            self.assertEqual((acl[b"uid"], acl[b"gid"]), (file.stat().st_uid, file.stat().st_gid))
                            self.assertTrue(acl[b"un"])
                            self.assertTrue(acl[b"gn"])
                        else:
                            self.assertNotIn(b"acl", logical)
                            self.assertNotIn(b"acl", folder.logical_main(child))
                        file.chmod(0o600)
                        folder.scan()
                        path = folder.wire_path((b"note",))
                        updated = folder.logical_main(folder.records[path].entry[b"main"])
                        if mode:
                            self.assertEqual(updated[b"acl"][0][b"perm"], 0o600)
                        file.unlink()
                        folder.scan()
                        deleted = folder.logical_main(folder.records[path].entry[b"main"])
                        self.assertEqual(deleted[b"state"], 2)
                        self.assertEqual(deleted.get(b"acl"), updated.get(b"acl"))
                    finally:
                        store.close()

    def test_publication_vectors(self):
        path = Path(__file__).resolve().parents[2] / "resources/test-vectors/posix-acl-publication.json"
        status = os.stat_result((0o106640, 0, 0, 1, 12, 34, 0, 0, 0, 0))
        for case in json.loads(path.read_text()):
            user, group = case["user"], case["group"]
            with (
                self.subTest(case=case),
                patch("rustle_sync.posix_acl.pwd.getpwuid", return_value=(user,), side_effect=None if user else KeyError),
                patch("rustle_sync.posix_acl.grp.getgrgid", return_value=(group,), side_effect=None if group else KeyError),
            ):
                expected = {b"type": 0, b"uid": 12, b"gid": 34, b"perm": 0o640,
                            b"un": user.encode(), b"gn": group.encode()} if case["publish"] else None
                self.assertEqual(publication_acl(status, case["mode"]), expected)

    def test_missing_local_name_omits_entire_acl_in_name_mode(self):
        for error in (KeyError, OSError):
            with patch("rustle_sync.posix_acl.pwd.getpwuid", side_effect=error):
                self.assertIsNone(publication_acl(os.stat(__file__), 2))

    def test_node_rejects_invalid_mode_types_and_values(self):
        for mode in (False, 1.0, "2", None, 3, -1):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "posix_fs_acl_mode"):
                Node(None, {"posix_fs_acl_mode": mode})
