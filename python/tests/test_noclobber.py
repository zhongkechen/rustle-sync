# SPDX-License-Identifier: MPL-2.0

import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync import filesystem
from rustle_sync.filesystem import install_chunks, install_noclobber, open_directory
from rustle_sync.placeholders import create_marker, read_marker


class NoclobberTests(unittest.TestCase):
    def test_new_file_without_hardlinks(self):
        with TemporaryDirectory() as raw:
            root = Path(raw)
            with patch("os.link", side_effect=OSError(errno.EOPNOTSUPP, "no hard links")):
                # The platform's real exclusive rename must succeed, or the
                # unsupported primitive must be reported without a final file.
                if filesystem._EXCLUSIVE_RENAME is None:
                    with self.assertRaises(OSError):
                        install_chunks(root, (b"new",), (b"received",))
                    self.assertEqual(list(root.iterdir()), [])
                else:
                    install_chunks(root, (b"new",), (b"received",))
                    create_marker(root, (b"other.rsls",), b"a" * 64)
                    self.assertEqual((root / "new").read_bytes(), b"received")
                    self.assertEqual(read_marker(root, (b"other.rsls",))[0], b"a" * 64)
                    self.assertEqual(sorted(p.name for p in root.iterdir()), ["new", "other.rsls"])

    def test_collision_preserves_source_and_existing_destination(self):
        with TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "staged").write_bytes(b"received")
            (root / "target").write_bytes(b"local edit")
            with open_directory(root, ()) as directory:
                with self.assertRaises(FileExistsError):
                    install_noclobber(directory, b"staged", b"target")
            self.assertEqual((root / "staged").read_bytes(), b"received")
            self.assertEqual((root / "target").read_bytes(), b"local edit")

    def test_old_kernel_uses_hardlink_only(self):
        with TemporaryDirectory() as raw:
            root = Path(raw)
            with patch.object(filesystem, "_EXCLUSIVE_RENAME", side_effect=OSError(errno.ENOSYS, "old kernel")):
                install_chunks(root, (b"new",), (b"received",))
            self.assertEqual([p.name for p in root.iterdir()], ["new"])
            self.assertEqual((root / "new").read_bytes(), b"received")

    def test_no_safe_primitive_leaves_no_partial_file(self):
        with TemporaryDirectory() as raw:
            root = Path(raw)
            with patch.object(filesystem, "_EXCLUSIVE_RENAME", side_effect=OSError(errno.ENOTSUP, "no exclusive rename")), \
                 patch("os.link", side_effect=OSError(errno.EPERM, "no hard links")):
                with self.assertRaisesRegex(OSError, "cannot safely install"):
                    install_chunks(root, (b"new",), (b"received",))
            self.assertEqual(list(root.iterdir()), [])

    def test_destination_created_at_publish_time_is_not_clobbered(self):
        with TemporaryDirectory() as raw:
            root = Path(raw)
            real = filesystem.install_noclobber

            def racer(directory, source, target):
                (root / "new").write_bytes(b"local edit")
                real(directory, source, target)

            with patch.object(filesystem, "install_noclobber", side_effect=racer):
                with self.assertRaises(FileExistsError):
                    install_chunks(root, (b"new",), (b"incoming",))
            self.assertEqual((root / "new").read_bytes(), b"local edit")
            self.assertEqual([p.name for p in root.iterdir()], ["new"])
