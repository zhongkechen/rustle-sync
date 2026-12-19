# SPDX-License-Identifier: MPL-2.0
"""Checks for scanning a live ciphertext replica during publication."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from test_recovery import replica_file_sizes


class RecoveryObservationTests(unittest.TestCase):
    def test_staged_replacement_is_not_counted_as_a_published_block(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "CIPHERTEXTDIR"
            nested.mkdir()
            block = nested / "PUBLISHED"
            block.write_bytes(b"test")
            (nested / ".rustle-sync-kUa33s").write_bytes(b"temporary bytes")
            (nested / ".rustle-sync-000000000000000000000000.tmp").write_bytes(b"temporary bytes")
            self.assertEqual(replica_file_sizes(root), {block: 4})
            extra = nested / "UNEXPECTED"
            extra.write_bytes(b"other")
            self.assertEqual(replica_file_sizes(root), {block: 4, extra: 5})

    def test_disappearing_published_path_requires_a_new_observation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root / "OLD", root / "NEW"
            old.write_bytes(b"test")
            stat = Path.stat

            def publish_on_stat(path, *args, **kwargs):
                if path == old and not new.exists():
                    old.replace(new)
                return stat(path, *args, **kwargs)

            with patch.object(Path, "stat", publish_on_stat):
                self.assertIsNone(replica_file_sizes(root))
            self.assertEqual(replica_file_sizes(root), {new: 4})
