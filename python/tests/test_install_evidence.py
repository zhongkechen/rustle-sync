# SPDX-License-Identifier: MPL-2.0
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.install_evidence import (ABSENT, PathCheckpoint, RecoveryAction,
                                         observe_regular_leaf, observe_regular_path,
                                         reconcile_observed_path)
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

    def test_nested_evidence_distinguishes_missing_leaf_from_unknown_parent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "parent").mkdir()
            (root / "alias").symlink_to(root / "parent", target_is_directory=True)
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                def observe(path):
                    return observe_regular_path(fd, path, byte_limit=16)

                self.assertEqual(observe(b"parent/leaf"), ABSENT)
                for path in (b"missing/leaf", b"alias/leaf", b"/parent/leaf",
                             b"parent//leaf", b"parent/./leaf", b"parent/../leaf", b"leaf/",
                             b"a/" * 256 + b"leaf", b"x" * 4096, b"nul\x00/leaf"):
                    with self.subTest(path=path[:30]):
                        self.assertIsNone(observe(path))
                def recreate_leaf(parent, leaf, **kwargs):
                    result = observe_regular_leaf(parent, leaf, **kwargs)
                    (root / "parent" / "leaf").write_bytes(b"new")
                    return result

                with patch("rustle_sync.install_evidence.observe_regular_leaf", side_effect=recreate_leaf):
                    self.assertIsNone(observe(b"parent/leaf"))
                self.assertEqual((root / "parent" / "leaf").read_bytes(), b"new")

                (root / "parent" / "leaf").write_bytes(b"old")
                self.assertIsNotNone(observe(b"parent/leaf"))

                def replace_parent(parent, leaf, **kwargs):
                    result = observe_regular_leaf(parent, leaf, **kwargs)
                    (root / "parent").rename(root / "detached")
                    (root / "parent").mkdir()
                    (root / "parent" / "leaf").write_bytes(b"new")
                    return result

                with patch("rustle_sync.install_evidence.observe_regular_leaf", side_effect=replace_parent):
                    self.assertIsNone(observe(b"parent/leaf"))
                self.assertEqual((root / "parent" / "leaf").read_bytes(), b"new")
            finally:
                os.close(fd)

    def test_expected_and_observed_checkpoint_recovery(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "leaf"
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                observe = lambda: observe_regular_leaf(fd, b"leaf", byte_limit=16)
                path.write_bytes(b"old")
                before = observe()
                digest = sha256(b"next").digest()
                planned = PathCheckpoint("replace", digest, before, "planned")
                self.assertIs(planned.recover(before), RecoveryAction.UNFINISHED)
                self.assertEqual(planned.successor_base(before), (RecoveryAction.UNFINISHED, before))
                self.assertEqual(planned.successor_base(None), (RecoveryAction.BLOCK, None))
                self.assertIs(planned.recover(None), RecoveryAction.BLOCK)
                self.assertIs(planned.recover(ABSENT), RecoveryAction.BLOCK)
                # A same-content update can still require metadata changes.
                same = PathCheckpoint("replace", before.digest, before, "planned")
                self.assertIs(same.recover(before), RecoveryAction.UNFINISHED)

                path.write_bytes(b"next")
                result = observe()
                self.assertIs(planned.recover(result), RecoveryAction.VERIFY_RESULT)
                self.assertEqual(planned.successor_base(result), (RecoveryAction.VERIFY_RESULT, None))
                complete = PathCheckpoint("replace", digest, before, "complete", result)
                self.assertIs(complete.recover(result), RecoveryAction.COMPLETE)
                self.assertEqual(complete.successor_base(result), (RecoveryAction.COMPLETE, result))
                path.chmod(0o400)
                self.assertEqual(observe().digest, digest)
                self.assertIs(complete.recover(observe()), RecoveryAction.BLOCK)
                self.assertEqual(complete.successor_base(observe()), (RecoveryAction.BLOCK, None))
                blocked = PathCheckpoint("replace", digest, before, "blocked", result)
                self.assertIs(blocked.recover(result), RecoveryAction.BLOCK)
                self.assertEqual(blocked.successor_base(result), (RecoveryAction.BLOCK, None))
                new = PathCheckpoint("replace", digest, ABSENT, "planned")
                self.assertEqual(new.successor_base(ABSENT), (RecoveryAction.UNFINISHED, ABSENT))

                before_delete = observe()
                delete = PathCheckpoint("delete", None, before_delete, "planned")
                path.unlink()
                self.assertIs(delete.recover(observe()), RecoveryAction.VERIFY_RESULT)
                deleted = PathCheckpoint("delete", None, before_delete, "complete", ABSENT)
                self.assertIs(deleted.recover(observe()), RecoveryAction.COMPLETE)
                self.assertEqual(deleted.successor_base(observe()), (RecoveryAction.COMPLETE, ABSENT))
                path.write_bytes(b"next")
                self.assertIs(deleted.recover(observe()), RecoveryAction.BLOCK)
                self.assertEqual(deleted.successor_base(observe()), (RecoveryAction.BLOCK, None))
                self.assertEqual(path.read_bytes(), b"next")

                for invalid in (
                    ("replace", digest, before, "complete", None),
                    ("replace", digest, before, "planned", result),
                    ("replace", digest, before, "complete", before),
                    ("replace", digest, before, "complete", ABSENT),
                    ("delete", None, before, "complete", result),
                    ("delete", digest, before, "planned", None),
                    ("replace", b"short", before, "planned", None),
                    ("replace", digest, None, "planned", None),
                ):
                    with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                        PathCheckpoint(*invalid)
            finally:
                os.close(fd)
