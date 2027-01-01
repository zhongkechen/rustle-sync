# SPDX-License-Identifier: MPL-2.0
"""Exercise shared state records on the installed implementation, without opening native storage."""

from contextlib import closing
from importlib.resources import files
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import RLock
import unittest
from unittest.mock import patch

from rustle_sync import root_identity, store
from rustle_sync.codec import sha
from rustle_sync.protocol import StandardKey


class MemoryStore(store.Store):
    """Supply a disposable SQLite connection to the real record methods.

    This does not run or substitute for the platform-specific disk initializer.
    """

    def __init__(self):
        self._lock = RLock()
        self._db = sqlite3.connect(":memory:")
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(files("rustle_sync").joinpath("state_schema.sql").read_text(encoding="utf-8"))

    def close(self):
        self._db.close()


class PortableStateRecordsTests(unittest.TestCase):
    def test_folder_signed_index_and_stage_records_round_trip(self):
        with closing(MemoryStore()) as storage:
            key = StandardKey.generate(version=2)
            config = store.FolderConfig("42", key.key.decode(), "fixture", None,
                                        selective=True, selected=("nested/é.txt",))
            storage.put_folder(config)
            self.assertEqual(list(storage.folders()), [config])
            path = (b"nested", "é.txt".encode())
            main = {b"path": list(path), b"size": 7, b"state": 1, b"type": 1,
                    b"time": 1, b"otime": 1, b"owner": b"x" * 20, b"npieces": 1}
            info = {b"pieces": sha(b"fixture"), b"length": 7, b"piece length": 7}
            main[b"hash"] = sha(info[b"pieces"])
            entry = {b"main": main, b"sig": key.sign_manifest(main)}
            record = store.FileRecord(entry, None, info)
            storage.put_partial_file("42", entry, info)
            self.assertEqual(list(storage.partial_files("42")), [(entry, info, None)])
            storage.put_stage_progress("42", b"/".join(path), entry[b"sig"], 0, 7)
            self.assertEqual(storage.stage_progress("42", b"/".join(path), entry[b"sig"]), {0: 7})
            storage.put_files("42", {path: record}, finished=(path,))
            self.assertEqual(list(storage.partial_files("42")), [])
            self.assertEqual(storage.files("42"), {path: record})
            saved = storage.files("42")[path].entry
            key.verify_manifest(key.signer.public_key(), saved[b"sig"], saved[b"main"])
            with storage.transaction() as db:
                raw = json.loads(db.execute("SELECT config FROM folders WHERE id='42'").fetchone()[0])
                self.assertEqual(raw["selected"], [b"/".join(path).hex()])
                raw["future_extension"] = {"kept": True}
                db.execute("UPDATE folders SET config=? WHERE id='42'", (json.dumps(raw),))
            storage.put_folder(config)
            with storage.transaction() as db:
                raw = json.loads(db.execute("SELECT config FROM folders WHERE id='42'").fetchone()[0])
                self.assertEqual(raw["future_extension"], {"kept": True})
                db.execute("UPDATE files SET path=? WHERE folder='42'", (b"wrong",))
            with self.assertRaisesRegex(ValueError, "path mismatch"):
                storage.files("42")

    def test_shared_root_record_requires_continuity(self):
        identity = root_identity.RootIdentity((10, 123), "01" * 16, "03" * 32)
        saved = {"root_identity": [10, 123], "root_volume_uuid": identity.volume_uuid,
                 "root_id_hash": identity.marker}
        self.assertEqual(root_identity.RootIdentity.from_config(saved), identity)
        current = root_identity.RootIdentity((20, 123), identity.volume_uuid, identity.marker)
        self.assertTrue(identity.accepts(current))
        self.assertEqual(identity.renumbering(current), (10, 20))
        for bad in (root_identity.RootIdentity((20, 124), identity.volume_uuid, identity.marker),
                    root_identity.RootIdentity((20, 123), "02" * 16, identity.marker),
                    root_identity.RootIdentity((20, 123), identity.volume_uuid)):
            self.assertFalse(identity.accepts(bad))
        with self.assertRaises(ValueError):
            root_identity.RootIdentity.from_config({"root_id_hash": identity.marker})

    def test_unavailable_disk_operations_fail_before_io(self):
        with TemporaryDirectory() as temp, \
                patch.object(store, "_POSIX_STORE_AVAILABLE", False), \
                patch.object(root_identity, "_POSIX_ROOT_AVAILABLE", False):
            root = Path(temp) / "uncreated"
            with self.assertRaisesRegex(NotImplementedError, "on-disk sync state"):
                store.Store(root)
            with self.assertRaisesRegex(NotImplementedError, "on-disk sync state"):
                store.StandaloneStageProgress(root / "stage.sqlite3")
            with self.assertRaisesRegex(NotImplementedError, "identity observation"):
                root_identity.root_identity(root)
            with self.assertRaisesRegex(NotImplementedError, "identity observation"):
                root_identity.ensure_root_marker(root, None, b"fixture", "42")
            with self.assertRaisesRegex(NotImplementedError, "identity observation"):
                root_identity.observe_directory(-1)
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_native_platform_availability_is_not_inferred_from_import(self):
        self.assertEqual(store._POSIX_STORE_AVAILABLE, os.name == "posix")
        self.assertEqual(root_identity._POSIX_ROOT_AVAILABLE, os.name == "posix")
        if os.name == "nt":
            self.assertNotIn("fcntl", vars(root_identity))
            with TemporaryDirectory() as temp:
                root = Path(temp) / "state"
                with self.assertRaises(NotImplementedError):
                    store.Store(root)
                with self.assertRaises(NotImplementedError):
                    root_identity.root_identity(root)
                self.assertFalse(root.exists())
