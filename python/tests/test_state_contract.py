# SPDX-License-Identifier: MPL-2.0

import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.jobs import TransferJobRecord
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store


class DiskContractTests(unittest.TestCase):
    def test_durable_wal_commit_visible_to_second_connection_and_checkpointed_on_close(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rustle-sync.sqlite3"
            store = Store(tmp)
            try:
                with store.transaction() as db:
                    self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
                    self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (2,))
                store.set_setting("fixture", 42)
                self.assertGreater(path.with_name(path.name + "-wal").stat().st_size, 0)
                with sqlite3.connect(path) as reader:
                    self.assertEqual(reader.execute("SELECT value FROM settings WHERE name='fixture'").fetchone(), ("42",))
                reader.close()
            finally:
                store.close()
            self.assertFalse(path.with_name(path.name + "-wal").exists())
            reopened = Store(tmp)
            try:
                self.assertEqual(reopened.setting("fixture"), 42)
            finally:
                reopened.close()

    def test_legacy_stage_upgrade_validates_before_enabling_wal(self):
        for valid in (False, True):
            with self.subTest(valid=valid), TemporaryDirectory() as tmp:
                path = Path(tmp) / "rustle-sync.sqlite3"
                store = Store(tmp)
                store.close()
                with sqlite3.connect(path) as db:
                    db.execute("PRAGMA journal_mode = DELETE")
                    db.execute("DROP TABLE partial_stage_progress")
                    if not valid:
                        db.execute("UPDATE settings SET value='null' WHERE name='peer_id'")
                db.close()
                previous = path.read_bytes()
                if not valid:
                    with self.assertRaisesRegex(ValueError, "Invalid persisted peer ID"):
                        Store(tmp)
                    self.assertEqual(path.read_bytes(), previous)
                    with sqlite3.connect(path) as db:
                        self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("delete",))
                        self.assertIsNone(db.execute(
                            "SELECT 1 FROM sqlite_schema WHERE name='partial_stage_progress'"
                        ).fetchone())
                    db.close()
                else:
                    upgraded = Store(tmp)
                    try:
                        with upgraded.transaction() as db:
                            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
                            self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (2,))
                            self.assertEqual(db.execute(
                                "SELECT 1 FROM sqlite_schema WHERE name='partial_stage_progress'"
                            ).fetchone(), (1,))
                    finally:
                        upgraded.close()

    def test_storage_lock_refuses_second_store_and_preserves_identity(self):
        with TemporaryDirectory() as tmp:
            marker = Path(tmp) / "daemon.lock"
            marker.write_bytes(b"persistent lock inode")
            store = Store(tmp)
            try:
                identity = store.peer_id()
                with self.assertRaisesRegex(RuntimeError, "already in use"):
                    Store(tmp)
                self.assertEqual(store.peer_id(), identity)
            finally:
                store.close()
            reopened = Store(tmp)
            try:
                self.assertEqual(reopened.peer_id(), identity)
                self.assertEqual(marker.read_bytes(), b"persistent lock inode")
            finally:
                reopened.close()

    def test_storage_lock_refuses_symlink_before_creating_database(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "state"
            directory.mkdir()
            target = Path(tmp) / "outside"
            target.write_bytes(b"preserve outside")
            (directory / "daemon.lock").symlink_to(target)
            with self.assertRaises(OSError):
                Store(directory)
            self.assertFalse((directory / "rustle-sync.sqlite3").exists())
            self.assertEqual(target.read_bytes(), b"preserve outside")

    def test_folder_update_keeps_extension_fields(self):
        with TemporaryDirectory() as tmp:
            store = Store(tmp)
            try:
                key = StandardKey.generate(version=2).key.decode()
                store.put_folder(FolderConfig("42", key, "before", None))
                with store.transaction() as db:
                    [(raw,)] = db.execute("SELECT config FROM folders WHERE id = '42'").fetchall()
                    data = json.loads(raw)
                    data["future_extension"] = {"kept": True}
                    db.execute("UPDATE folders SET config = ? WHERE id = '42'", (json.dumps(data),))
                [saved] = store.folders()
                self.assertIsNone(saved.path)
                store.put_folder(FolderConfig("42", key, "after", None))
                with store.transaction() as db:
                    [(raw,)] = db.execute("SELECT config FROM folders WHERE id = '42'").fetchall()
                self.assertEqual(json.loads(raw)["future_extension"], {"kept": True})
                self.assertEqual(json.loads(raw)["name"], "after")
            finally:
                store.close()

    def test_native_group_binding_persists_separate_signed_id(self):
        with TemporaryDirectory() as tmp:
            store = Store(tmp)
            key = StandardKey.generate(version=2).key.decode()
            config = FolderConfig("42", key, "linked", None,
                                  native_group="ab" * 20, native_id=-(1 << 63), native_pending=True)
            store.put_folder(config)
            store.close()
            store = Store(tmp)
            try:
                [saved] = store.folders()
                self.assertEqual(saved, config)
                with self.assertRaises(ValueError):
                    FolderConfig("42", key, "linked", None, native_id=4)
                with self.assertRaises(ValueError):
                    FolderConfig("42", key, "linked", None, native_pending=True)
            finally:
                store.close()

    def test_selection_hex_paths_upgrade_without_confusing_old_hex_looking_names(self):
        with TemporaryDirectory() as tmp:
            store = Store(tmp)
            try:
                key = StandardKey.generate(version=2).key.decode()
                raw = {
                    "id": "42", "key": key, "name": "fixture", "path": None,
                    "selected": ["ff", "nested/\ufffd", os.fsdecode(b"nested/\xff")],
                    "excluded": ["nested/fe", os.fsdecode(b"nested/\xfe")],
                    "extension": {"kept": True},
                }
                with store.transaction() as db:
                    db.execute("INSERT INTO folders VALUES (?, ?)", ("42", json.dumps(raw)))
                [before] = store.folders()
                self.assertEqual(before.selected, tuple(raw["selected"]))
                self.assertEqual(before.excluded, tuple(raw["excluded"]))
                store.upgrade_folder_selections()
                with store.transaction() as db:
                    [(saved_raw,)] = db.execute("SELECT config FROM folders").fetchall()
                saved = json.loads(saved_raw)
                self.assertEqual(saved["format"], "A")
                self.assertEqual(saved["selected"], ["6666", "6e65737465642fefbfbd", "6e65737465642fff"])
                self.assertEqual(saved["excluded"], ["6e65737465642f6665", "6e65737465642ffe"])
                self.assertEqual(saved["extension"], raw["extension"])
                self.assertEqual(list(store.folders()), [before])
            finally:
                store.close()
            reopened = Store(tmp)
            try:
                self.assertEqual(list(reopened.folders()), [before])
                reopened.upgrade_folder_selections()
                with reopened.transaction() as db:
                    self.assertEqual(db.execute("SELECT config FROM folders").fetchone(), (saved_raw,))
            finally:
                reopened.close()

    def test_formatted_selection_rejects_invalid_hex_paths_and_wrong_family(self):
        with TemporaryDirectory() as tmp:
            store = Store(tmp)
            try:
                key = StandardKey.generate(version=2).key.decode()
                base = {"id": "42", "key": key, "format": "A", "name": "fixture", "path": None}
                invalid = [
                    {"selected": ["FF"]}, {"selected": ["ff 00"]}, {"selected": ["f"]},
                    {"selected": ["2e2e"]}, {"selected": ["2f61"]}, {"selected": ["2e73796e63"]},
                    {"selected": ["610062"]}, {"selected": [1]}, {"excluded": "ff"},
                    {"format": "B"}, {"format": None},
                ]
                for changes in invalid:
                    with self.subTest(changes=changes):
                        raw = json.dumps({**base, **changes})
                        with store.transaction() as db:
                            db.execute("INSERT OR REPLACE INTO folders VALUES (?, ?)", ("42", raw))
                        with self.assertRaises(ValueError):
                            list(store.folders())
                        with store.transaction() as db:
                            self.assertEqual(db.execute("SELECT config FROM folders").fetchone(), (raw,))
            finally:
                store.close()

    def test_unknown_format_is_not_rewritten(self):
        for app, version in ((0, 0), (0x52534C53, 99)):
            with self.subTest(app=app, version=version), TemporaryDirectory() as tmp:
                path = Path(tmp) / "rustle-sync.sqlite3"
                with sqlite3.connect(path) as db:
                    db.executescript(
                        f"PRAGMA application_id = {app}; PRAGMA user_version = {version}; "
                        "CREATE TABLE marker (v TEXT); INSERT INTO marker VALUES ('unchanged');"
                    )
                db.close()
                old = path.read_bytes()
                with self.assertRaisesRegex(ValueError, "Unsupported shared state format"):
                    Store(tmp)
                self.assertEqual(path.read_bytes(), old)

    def test_job_contract_does_not_depend_on_dataclass_export(self):
        row = {"id": "fixture", "master": True, "job_type": 4, "state": 1,
               "name": "job", "key": "test", "dest_path": "/test", "staging_path": "",
               "created_at": 42, "hosts": ["127.0.0.1:1000"], "extension": True}
        job = TransferJobRecord.from_dict(row)
        self.assertEqual(job.hosts, ("127.0.0.1:1000",))
        self.assertEqual(job.to_dict()["hosts"], ["127.0.0.1:1000"])
        self.assertEqual(job.to_dict()["created_at"], 42)
        self.assertNotIn("extension", job.to_dict())


    def test_working_job_registration_and_record_are_persisted_together(self):
        with TemporaryDirectory() as tmp:
            store = Store(tmp)
            try:
                stage = str(store.directory / ".TransferJobs" / "fixture-a" / "recv")
                key = StandardKey.generate(version=2).read_key
                job = {"id": "fixture-a", "key": key, "staging_path": stage, "master": False,
                       "name": "fixture", "job_type": 5, "state": 3, "created_at": 42,
                       "dest_path": str(Path(tmp).parent / "dest")}
                wrong = FolderConfig("__job_fixture-a", key, "fixture", "/wrong", service=True)
                with self.assertRaisesRegex(ValueError, "registration does not match"):
                    store.put_job("fixture-a", job, folder=wrong)
                self.assertEqual(list(store.jobs()), [])
                self.assertEqual(list(store.folders()), [])

                config = FolderConfig("__job_fixture-a", key, "fixture", stage, service=True)
                with store.transaction() as db:
                    db.execute("""CREATE TRIGGER reject_job AFTER INSERT ON transfer_jobs
                                  BEGIN SELECT RAISE(ABORT, 'test job write failed'); END""")
                with self.assertRaisesRegex(sqlite3.IntegrityError, "test job write failed"):
                    store.put_job("fixture-a", job, folder=config)
                self.assertEqual(list(store.jobs()), [])
                self.assertEqual(list(store.folders()), [])
                with store.transaction() as db:
                    db.execute("DROP TRIGGER reject_job")

                store.put_job("fixture-a", job, folder=config)
                self.assertEqual(list(store.jobs()), [job])
                self.assertEqual([f.id for f in store.folders()], [config.id])
                with store.transaction() as db:
                    expanded = json.dumps({**job, "future_extension": {"kept": True}})
                    db.execute("UPDATE transfer_jobs SET data=? WHERE id=?", (expanded, "fixture-a"))
                changed = {**job, "usehosts": False}
                store.put_job("fixture-a", changed, folder=config)
                self.assertEqual(list(store.jobs()), [{**changed, "future_extension": {"kept": True}}])
                store.remove_job("fixture-a")
                self.assertEqual(list(store.jobs()), [])
                self.assertEqual(list(store.folders()), [])
            finally:
                store.close()
