# SPDX-License-Identifier: MPL-2.0

"""Local failures during eviction must not publish deletion records."""

import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rustle_sync.daemon import Node
from rustle_sync.index import Folder
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store
from rustle_sync.streams import write_xattr


class SelectiveEvictionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.share = self.root / "share"
        (self.share / ".sync").mkdir(parents=True)
        (self.share / ".sync/StreamsList").write_bytes(b"user.fixture\n")
        self.store = Store(self.root / "state")
        self.addCleanup(self.store.close)
        # No background scans: explicitly scan once before and after the
        # injected failure so this tests durable observations deterministically.
        self.node = Node(self.store, {
            "listening_address": "127.0.0.1", "listening_port": 0,
            "directory_root": str(self.root), "lan_discovery": False,
            "enable_utp": False,
        })
        self.addCleanup(self.node.close)

    def prepare_folder(self, *, deletetotrash):
        (self.share / "group").mkdir()
        for name in ("one", "two"):
            path = self.share / "group" / name
            path.write_bytes(b"locally retained share contents")
            self.assertTrue(write_xattr(path, b"user.fixture", b"locally retained attribute"))
        self.folder = self.node.add_folder(
            str(self.share), StandardKey.generate(version=2),
            force=True, deletetotrash=deletetotrash, selective=deletetotrash,
        )
        self.folder.scan()
        self.files = [path for path, record in self.folder.records.items() if record.entry[b"main"][b"type"] == 1]
        self.assertEqual(set(self.files), {(b"group", b"one"), (b"group", b"two")})
        self.original = dict(self.folder.records)
        for path in self.files:
            self.assertIsNotNone(self.original[(*path, b"user.fixture")].stamp)

    def assert_safe_partial_eviction(self):
        evicted, retained = self.files
        self.assertFalse(self.share.joinpath(*map(os.fsdecode, evicted)).exists())
        remaining_path = self.share.joinpath(*map(os.fsdecode, retained))
        self.assertTrue(remaining_path.is_file(), "the failed eviction must leave the file in place")
        self.assertEqual(remaining_path.read_bytes(), b"locally retained share contents")
        # Load observations from SQLite, as a daemon would after a stop/start.
        reopened = Folder(self.folder.config, self.store, self.node.peer_id)
        for path in (evicted, (*evicted, b"user.fixture")):
            self.assertIsNone(self.folder.records[path].stamp)
            self.assertIsNone(reopened.records[path].stamp)
            self.assertEqual(reopened.records[path].entry, self.original[path].entry)
        for folder in (self.folder, reopened):
            folder.scan()
            for path, record in self.original.items():
                self.assertEqual(folder.records[path].entry, record.entry)
                self.assertEqual(folder.records[path].entry[b"main"][b"state"], 1)

    def test_later_archive_failure_cannot_turn_first_eviction_into_deletion(self):
        self.prepare_folder(deletetotrash=True)
        archive = self.folder.archive_file

        def fail_second(root, path, stamp, reason):
            if path == self.files[1]:
                raise OSError(errno.ENOSPC, "injected archive write failure")
            return archive(root, path, stamp, reason)

        with patch.object(self.folder, "archive_file", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "injected archive write failure"):
                self.node.select_file(self.folder.config.id, "group", False)
        self.assert_safe_partial_eviction()

    def test_database_write_failure_cannot_unlink_the_affected_file(self):
        self.prepare_folder(deletetotrash=False)
        put_files = self.store.put_files

        def fail_second(folder, changes, **kwargs):
            if self.files[1] in changes:
                raise OSError(errno.ENOSPC, "injected observation write failure")
            return put_files(folder, changes, **kwargs)

        with patch.object(self.store, "put_files", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "injected observation write failure"):
                self.node.set_selective(self.folder.config.id, True, clear=True)
        self.assert_safe_partial_eviction()

    def test_explicit_removal_does_not_lose_file_when_commit_fails(self):
        self.prepare_folder(deletetotrash=True)
        path = self.files[0]
        target = self.share.joinpath(*map(os.fsdecode, path))
        name = "/".join(map(os.fsdecode, path))
        self.node.select_file(self.folder.config.id, name, True)
        before = self.folder.config
        with patch.object(self.store, "put_files", side_effect=OSError(errno.ENOSPC, "injected removal commit failure")):
            with self.assertRaisesRegex(OSError, "injected removal commit failure"):
                self.node.select_file(self.folder.config.id, name, False, remove=True)
        self.assertEqual(target.read_bytes(), b"locally retained share contents")
        self.assertEqual(self.folder.config, before)
        reopened = Folder(self.folder.config, self.store, self.node.peer_id)
        self.assertEqual(reopened.records[path].entry, self.original[path].entry)
        self.assertEqual(reopened.records[path].entry[b"main"][b"state"], 1)
        self.assertFalse(list(target.parent.glob(".rustle-sync-*.evicted")))

    def test_explicit_removal_commit_failure_does_not_overwrite_new_file(self):
        self.prepare_folder(deletetotrash=True)
        path = self.files[0]
        target = self.share.joinpath(*map(os.fsdecode, path))
        name = "/".join(map(os.fsdecode, path))
        self.node.select_file(self.folder.config.id, name, True)
        before = self.folder.config

        def fail_after_recreation(*args, **kwargs):
            target.write_bytes(b"concurrent edit")
            raise OSError(errno.ENOSPC, "injected removal commit failure")

        with patch.object(self.store, "put_files", side_effect=fail_after_recreation):
            with self.assertRaisesRegex(OSError, "injected removal commit failure"):
                self.node.select_file(self.folder.config.id, name, False, remove=True)
        self.assertEqual(target.read_bytes(), b"concurrent edit")
        self.assertEqual(self.folder.config, before)
        [backup] = list(target.parent.glob(".rustle-sync-*.evicted"))
        self.assertEqual(backup.read_bytes(), b"locally retained share contents")
        reopened = Folder(self.folder.config, self.store, self.node.peer_id)
        self.assertEqual(reopened.records[path].entry, self.original[path].entry)
        self.assertEqual(reopened.records[path].entry[b"main"][b"state"], 1)
