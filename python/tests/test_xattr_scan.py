# SPDX-License-Identifier: MPL-2.0

import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.index import Folder
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store
from rustle_sync.streams import _getxattr, _removexattr, _setxattr


class AttributeScanTests(unittest.TestCase):
    def test_unreadable_attribute_is_not_a_deletion(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "share"
            (root / ".sync").mkdir(parents=True)
            (root / ".sync/StreamsList").write_bytes(b"user.fixture\n")
            path = root / "note"
            path.write_bytes(b"unchanged")
            _setxattr(path, b"user.fixture", b"metadata")
            store = Store(Path(directory).resolve() / "state")
            try:
                key = StandardKey.generate(version=2)
                config = FolderConfig("fixture", key.key.decode(), "share", str(root))
                store.put_folder(config)
                folder = Folder(config, store, b"P" * 20)
                folder.scan()
                attr_path = (b"note", b"user.fixture")
                original = folder.records[attr_path].entry
                folder = Folder(config, store, b"P" * 20)
                for code in (errno.EPERM, errno.EOPNOTSUPP, errno.EIO):
                    with self.subTest(errno=code), patch(
                        "rustle_sync.streams._listxattr", return_value=[]
                    ), patch(
                        "rustle_sync.streams._getxattr", side_effect=OSError(code, "unavailable")
                    ) as probe:
                        folder.scan()
                        probe.assert_called()
                        self.assertEqual(folder.records[attr_path].entry, original)
                with patch("rustle_sync.streams._listxattr", return_value=[]):
                    folder.scan()  # A direct read sees the value even if listing omitted its name.
                self.assertEqual(folder.records[attr_path].entry, original)
                self.assertEqual(_getxattr(path, b"user.fixture"), b"metadata")
                _removexattr(path, b"user.fixture")
                folder.scan()
                self.assertEqual(folder.records[attr_path].entry[b"main"][b"state"], 2)
            finally:
                store.close()
