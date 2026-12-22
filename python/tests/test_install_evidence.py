# SPDX-License-Identifier: MPL-2.0
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.install_evidence import (ABSENT, PathCheckpoint, RecoveryAction,
                                         observe_regular_leaf, observe_regular_path,
                                         reconcile_observed_path, successor_plan_bases,
                                         prepare_successor_plan)
from rustle_sync.snapshot_history import Header, History, PathAction, origin


class InstallEvidenceTests(unittest.TestCase):
    def test_whole_successor_plan_preserves_every_old_path(self):
        share = bytes(range(32))
        history = History(share)
        def header(root, parents):
            value = Header(share, bytes([root]) * 32, tuple(sorted(parents)))
            return history.add_verified_header(value)
        a = header(1, (origin(share),))
        b = header(2, (a,))
        c = header(3, (b,))
        d = header(4, (a,))
        m = header(5, (c, d))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                def observe(name):
                    return observe_regular_path(fd, name, byte_limit=32)
                for name in ("x", "y", "z", "blocked"):
                    (root / name).write_bytes(b"old")
                old_x, old_y, old_z, old_blocked = [observe(n) for n in (b"x", b"y", b"z", b"blocked")]
                (root / "x").unlink()
                next_digest = sha256(b"next").digest()
                (root / "z").write_bytes(b"next")
                deleted = PathCheckpoint("delete", None, old_x, "complete", ABSENT)
                untouched = PathCheckpoint("replace", next_digest, old_y, "planned")
                unrecorded = PathCheckpoint("replace", next_digest, old_z, "planned")
                blocked = PathCheckpoint("replace", next_digest, old_blocked, "blocked")
                records = ((b"y", untouched), (b"x", deleted), (b"z", unrecorded), (b"blocked", blocked))
                observations = {b"x": observe(b"x"), b"y": observe(b"y"), b"z": observe(b"z")}
                self.assertIsNone(successor_plan_bases(history, b, (b,), tuple(sorted((b, d))),
                                                       records, observations))
                self.assertIsNone(successor_plan_bases(history, b, (b,), (b,), records, observations))
                self.assertIsNone(successor_plan_bases(history, b, (b,), (d,), records, observations))
                self.assertIsNone(successor_plan_bases(history, b, (b,), (c,), records, observations, budget=0))
                first = successor_plan_bases(history, b, (b,), (c,), records, observations)
                self.assertEqual([row.path for row in first], [b"blocked", b"x", b"y", b"z"])
                self.assertEqual([(row.action, row.base) for row in first], [
                    (RecoveryAction.BLOCK, None), (RecoveryAction.COMPLETE, ABSENT),
                    (RecoveryAction.UNFINISHED, old_y), (RecoveryAction.VERIFY_RESULT, None),
                ])
                unknown = successor_plan_bases(history, b, (b,), (c,), records,
                                               {k: v for k, v in observations.items() if k != b"y"})
                self.assertEqual(unknown[2].action, RecoveryAction.BLOCK)
                self.assertEqual(unknown[2].previous, untouched)
                self.assertIsNone(unknown[2].base)
                restore = ((b"x", PathCheckpoint("replace", next_digest, ABSENT, "planned")),)
                restored = prepare_successor_plan(history, b, (b,), (c,), records, restore, observations)
                self.assertTrue(restored.paths[1].ready)
                self.assertEqual(restored.paths[1].previous.previous, deleted)
                self.assertFalse(restored.paths[2].ready)  # omitted unfinished operation
                (root / "x").write_bytes(b"recreated")
                observations[b"x"] = observe(b"x")
                result = successor_plan_bases(history, b, tuple(sorted((c, d))), (m,), records, observations)
                self.assertEqual(result[1].action, RecoveryAction.BLOCK)
                self.assertIsNone(result[1].base)
                self.assertEqual(result[1].previous, deleted)
                self.assertEqual(result[0].previous, blocked)
                # A matching proposed before value cannot turn a recreated
                # deletion or an unrecorded matching result into a ready path.
                new_file = PathCheckpoint("replace", next_digest, ABSENT, "planned")
                proposed = (
                    (b"x", PathCheckpoint("delete", None, observations[b"x"], "planned")),
                    (b"y", untouched),
                    (b"z", PathCheckpoint("delete", None, observations[b"z"], "planned")),
                    (b"new", new_file),
                )
                all_observations = {**observations, b"new": observe(b"new")}
                replacement = prepare_successor_plan(history, b, (b,), (c,), records,
                                                      proposed, all_observations)
                self.assertEqual((replacement.pending, replacement.previous_heads, replacement.target),
                                 (b, (b,), c))
                replacement = replacement.paths
                self.assertEqual([(row.path, row.ready) for row in replacement],
                                 [(b"blocked", False), (b"new", True), (b"x", False),
                                  (b"y", True), (b"z", False)])
                self.assertEqual(replacement[0].previous.previous, blocked)
                self.assertIsNone(replacement[0].proposed)
                self.assertEqual(replacement[2].previous.previous, deleted)
                self.assertEqual(replacement[3].proposed, untouched)
                self.assertIsNone(prepare_successor_plan(history, b, (b,), (d,), records,
                                                         proposed, all_observations))
                for invalid in (proposed + ((b"blocked/child", new_file),),
                                proposed + ((b"y", untouched),),
                                proposed + ((b"other", deleted),)):
                    with self.assertRaises(ValueError):
                        prepare_successor_plan(history, b, (b,), (c,), records, invalid,
                                               all_observations)
                (root / "new").write_bytes(b"local")
                all_observations[b"new"] = observe(b"new")
                result = prepare_successor_plan(history, b, (b,), (c,), records,
                                                proposed, all_observations)
                self.assertFalse(result.paths[1].ready)
                self.assertEqual((root / "new").read_bytes(), b"local")
                self.assertEqual((root / "x").read_bytes(), b"recreated")
                self.assertEqual((root / "y").read_bytes(), b"old")
                for invalid_records, invalid_obs in (
                    (records + ((b"x", deleted),), observations),
                    (records + ((b"x/child", untouched), (b"x-else", untouched)), observations),
                    (records + ((b"../outside", untouched),), observations),
                    (records, {**observations, b"not-in-old-plan": ABSENT}),
                ):
                    with self.subTest(invalid_records=invalid_records), self.assertRaises(ValueError):
                        successor_plan_bases(history, b, (b,), (c,), invalid_records, invalid_obs)
            finally:
                os.close(fd)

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
