# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.recovery_generation import selected_index, verify_ciphertext_block


class RecoveryGenerationTests(unittest.TestCase):
    def test_read_only_selected_generation_no_fallback(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery = root / ".sync" / "Recovery"
            old, new = "a" * 64, "b" * 64
            old_index, new_index = recovery / old / "index", recovery / new / "index"
            for path, content in ((old_index, b"old"), (new_index, b"new")):
                path.parent.mkdir(parents=True)
                path.write_bytes(content)
            current = recovery / "CURRENT"
            current.write_bytes(f"{old}\n".encode("ascii"))
            self.assertEqual(selected_index(root, 3), (old, b"old"))
            with self.assertRaises(ValueError):
                selected_index(root, 2)
            current.write_bytes(f"{new}\n".encode("ascii"))
            self.assertEqual(selected_index(root, 3), (new, b"new"))
            new_index.unlink()
            with self.assertRaises(OSError):
                selected_index(root, 3)
            new_index.symlink_to(old_index)
            with self.assertRaises(OSError):
                selected_index(root, 3)
            for bad in (new, f"{new.upper()}\n", f"{new}\n\n"):
                current.write_bytes(bad.encode("ascii"))
                with self.assertRaises(ValueError):
                    selected_index(root, 3)
            self.assertEqual(old_index.read_bytes(), b"old")

    def test_immutable_block_must_match_authenticated_reference(self):
        from hashlib import sha256
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocks = root / ".sync" / "Recovery" / "blocks"
            blocks.mkdir(parents=True)
            payload = b"x" * (2 * 65_536 + 3)
            digest = sha256(payload).digest()
            target = blocks / digest.hex()
            with self.assertRaises(OSError):
                verify_ciphertext_block(root, len(payload), digest)

            target.write_bytes(payload)
            verify_ciphertext_block(root, len(payload), digest)
            for length in (len(payload) + 1, len(payload) - 1):
                with self.assertRaisesRegex(ValueError, "length mismatch"):
                    verify_ciphertext_block(root, length, digest)

            target.write_bytes(b"y" * len(payload))
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                verify_ciphertext_block(root, len(payload), digest)
            target.unlink()
            unrelated = root / "other"
            unrelated.write_bytes(payload)
            target.symlink_to(unrelated)
            with self.assertRaises(OSError):
                verify_ciphertext_block(root, len(payload), digest)
            self.assertEqual(unrelated.read_bytes(), payload)
