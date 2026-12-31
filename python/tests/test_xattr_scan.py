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
from rustle_sync.streams import (
    MAX_XATTR, StreamRules, _OversizedXattr, _getxattr, _removexattr, _setxattr,
    confirms_xattr_absence, list_xattrs, read_xattr, write_xattr,
)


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

    def test_oversized_attribute_is_skipped_and_never_inferred_deleted(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "share"
            (root / ".sync").mkdir(parents=True)
            (root / ".sync/StreamsList").write_bytes(
                b"user.small\nuser.exact\nuser.oversized\ncom.apple.ResourceFork\n"
            )
            note = root / "note"
            note.write_bytes(b"payload")
            sibling = root / "sibling"
            sibling.write_bytes(b"alive")
            _setxattr(note, b"user.small", b"ok")
            store = Store(Path(directory).resolve() / "state")
            try:
                key = StandardKey.generate(version=2)
                config = FolderConfig("oversized", key.key.decode(), "share", str(root))
                store.put_folder(config)
                folder = Folder(config, store, b"P" * 20)
                folder.scan()
                small_path = (b"note", b"user.small")
                original = folder.records[small_path].entry

                exact_value = b"x" * MAX_XATTR
                oversized_value = b"R" * (MAX_XATTR + 4096)
                rules = StreamRules(b"user.small\nuser.exact\nuser.oversized\n")

                def fake_getxattr(target, attr_name, *, follow_symlinks=True, max_size=None):
                    raw_name = os.fsencode(attr_name)
                    if raw_name == b"user.small":
                        return b"ok"
                    if raw_name == b"user.exact":
                        return exact_value
                    if raw_name == b"user.oversized":
                        if max_size is not None and len(oversized_value) > max_size:
                            raise _OversizedXattr(len(oversized_value))
                        return oversized_value
                    raise OSError(errno.ENODATA, "missing")

                with patch(
                    "rustle_sync.streams._listxattr",
                    return_value=[b"user.small", b"user.exact", b"user.oversized"],
                ), patch("rustle_sync.streams._getxattr", side_effect=fake_getxattr):
                    attrs = list_xattrs(note, rules)
                    self.assertEqual(set(attrs), {b"user.small", b"user.exact"})
                    self.assertEqual(read_xattr(note, b"user.exact"), exact_value)
                    self.assertIsNone(read_xattr(note, b"user.oversized"))
                    self.assertFalse(confirms_xattr_absence(root, (b"note",), b"user.oversized"))
                    folder.scan()

                self.assertIn((b"note",), folder.records)
                self.assertIn((b"sibling",), folder.records)
                self.assertIn((b"note", b"user.exact"), folder.records)
                self.assertNotIn((b"note", b"user.oversized"), folder.records)
                self.assertFalse(write_xattr(note, b"user.oversized", oversized_value))

                # Growing an already-indexed attribute past MAX_XATTR must not publish deletion.
                with patch("rustle_sync.streams._listxattr", return_value=[]), patch(
                    "rustle_sync.streams._getxattr", side_effect=_OversizedXattr(MAX_XATTR + 1)
                ):
                    folder.scan()
                self.assertEqual(folder.records[small_path].entry, original)

                # Exercise a real > 64 KiB xattr on filesystems that support it (e.g. macOS APFS).
                large_name = b"com.apple.ResourceFork" if os.uname().sysname == "Darwin" else b"user.oversized"
                try:
                    _setxattr(note, large_name, oversized_value)
                except OSError:
                    pass
                else:
                    folder.scan()
                    self.assertIn((b"note", b"user.small"), folder.records)
                    self.assertNotIn((b"note", large_name), folder.records)
            finally:
                store.close()
