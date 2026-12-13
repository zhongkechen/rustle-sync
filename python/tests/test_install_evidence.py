# SPDX-License-Identifier: MPL-2.0
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.install_evidence import ABSENT, observe_regular_leaf, reconcile_observed_path
from rustle_sync.snapshot_history import PathAction


class InstallEvidenceTests(unittest.TestCase):
    def test_actual_leaf_evidence_preserves_recreated_deleted_path(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "leaf"
            parent = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                observe = lambda cap: observe_regular_leaf(parent, b"leaf", byte_limit=cap)
                path.write_bytes(b"old")
                before = observe(3)
                self.assertIsNotNone(before)
                self.assertIsNone(observe(2))
                path.unlink()
                after = observe(3)
                self.assertEqual(after, ABSENT)
                self.assertEqual(
                    reconcile_observed_path(phase="planned", before=before, after=after, observed=observe(3)),
                    PathAction.COMPLETE,
                )
                path.write_bytes(b"new")
                self.assertEqual(
                    reconcile_observed_path(phase="complete", before=before, after=after, observed=observe(3)),
                    PathAction.BLOCK,
                )
                self.assertEqual(path.read_bytes(), b"new")
                path.unlink()
                path.symlink_to("not-present")
                self.assertIsNone(observe(3))
                self.assertEqual(
                    reconcile_observed_path(phase="planned", before=None, after=None, observed=observe(3)),
                    PathAction.BLOCK,
                )
                self.assertIsNone(observe_regular_leaf(parent, b"../leaf", byte_limit=3))
            finally:
                os.close(parent)
