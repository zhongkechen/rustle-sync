# SPDX-License-Identifier: MPL-2.0
import fcntl
from pathlib import Path
import tempfile
import unittest

from rustle_sync.protected_credentials import credential, rotate
from rustle_sync.volume_key import VolumeKey


class ProtectedCredentialTests(unittest.TestCase):
    def test_external_private_file_only(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            volume = root / "volume"
            volume.mkdir()
            private = root / "private"
            private.write_bytes(b"k" * 32)
            private.chmod(0o600)
            self.assertEqual(credential(volume, private), b"k" * 32)
            symlink = root / "alias"
            symlink.symlink_to(private)
            with self.assertRaises(OSError):
                credential(volume, symlink)
            private.chmod(0o644)
            with self.assertRaises(ValueError):
                credential(volume, private)
            under = volume / "private"
            private.rename(under)
            with self.assertRaises(ValueError):
                credential(volume, under)

    def test_failed_rotation_preserves_header_and_lock(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            header = root / "volume.key"
            key = VolumeKey.generate()
            old, recovery, new, rescue = (bytes([i]) * 32 for i in (1, 2, 3, 4))
            original = key.wrap(old, recovery)
            header.write_bytes(original)
            header.chmod(0o600)
            with self.assertRaises(ValueError):
                rotate(root, old, new, None)
            with self.assertRaises(ValueError):
                rotate(root, new, new, rescue)
            with (root / "daemon.lock").open("r+b") as guard:
                fcntl.flock(guard, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    rotate(root, old, new, rescue)
            self.assertEqual(header.read_bytes(), original)
            rotate(root, recovery, new, rescue, old_is_recovery=True)
            new_bytes = header.read_bytes()
            self.assertEqual(VolumeKey.unlock(new_bytes, new), key)
            self.assertEqual(VolumeKey.unlock(new_bytes, rescue, recovery=True), key)
            with self.assertRaises(ValueError):
                VolumeKey.unlock(new_bytes, old)
            self.assertEqual(header.stat().st_mode & 0o777, 0o600)
