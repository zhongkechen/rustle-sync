# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.archive import ARCHIVE, Archive, _try_clone_file
from rustle_sync.filedata import file_fingerprint
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store


class ArchiveCloneTests(unittest.TestCase):
    def test_archive_add_preserves_bytes_and_mode_with_clone_or_fallback(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "share"
            root.mkdir()
            source = root / "report.bin"
            payload = b"APFS copy-on-write archive fixture\n" * 64
            source.write_bytes(payload)
            os.chmod(source, 0o644)
            expected = file_fingerprint(source.lstat())
            store = Store(Path(directory).resolve() / "state")
            try:
                key = StandardKey.generate(version=2)
                store.put_folder(FolderConfig("f1", key.key.decode(), "share", str(root)))
                archive = Archive(store, "f1")
                item = archive.add(root, (b"report.bin",), expected, "replace")
                archived = root.joinpath(*(os.fsdecode(part) for part in (*ARCHIVE, *item.stored)))
                self.assertEqual(archived.read_bytes(), payload)
                self.assertEqual(archived.lstat().st_mode & 0o777, 0o600)
                self.assertEqual(source.read_bytes(), payload)
            finally:
                store.close()

    def test_try_clone_file_matches_platform(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "src.bin").write_bytes(b"clone-data")
            dir_fd = os.open(root, os.O_RDONLY)
            try:
                cloned = _try_clone_file(dir_fd, b"src.bin", dir_fd, b"dst.bin")
                if sys.platform == "darwin" and cloned:
                    self.assertEqual((root / "dst.bin").read_bytes(), b"clone-data")
                else:
                    self.assertFalse(cloned)
            finally:
                os.close(dir_fd)
