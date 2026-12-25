# SPDX-License-Identifier: MPL-2.0

"""Migration tests using generated share keys and synthetic stopped-state fixtures."""

from contextlib import closing, nullcontext
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.codec import encode, sha
from rustle_sync.encrypted import encrypt_file_data, encrypt_manifest_main, encrypt_piece_metadata, encrypted_meta_hash
from rustle_sync.index import Folder
from rustle_sync.protocol import StandardKey
from rustle_sync.store import Store


def state_file(path, value):
    rest = encode(value)[1:]
    path.write_bytes(b"d10:.fileguard40:" + sha(b"d" + rest).hex().encode() + rest)


def index_blob(fields):
    result = bytearray(b"1SFE\0")
    for tag, (width, value) in fields:
        if isinstance(value, bytes):
            result.extend(bytes((1, tag)) + len(value).to_bytes(4, "little") + value)
        else:
            result.extend(bytes((width.bit_length() + 1, tag)) + value.to_bytes(width, "little"))
    return bytes(result)


class MigrateTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.original = self.root / "original"
        self.original.mkdir()
        self.share = self.root / "share"
        (self.share / ".sync").mkdir(parents=True)
        self.output = self.root / "new-state"
        self.config = self.root / "original.json"
        self.owner = bytes(range(20))
        self.old_path = "/original-location"
        self.content = b"A" * 32768 + b"B" * 32768 + b"last"
        self.old = b"old bytes that must remain until the new file is complete"

    def fixture(self, *, version=2, read_only=False, inline=False, bitmap=b"\x03\0\0\0",
                placeholder=False):
        self.key = StandardKey.generate(version=version)
        secret = self.key.read_key.encode() if read_only else self.key.key
        self.config.write_text(json.dumps({
            "shared_folders": [{"dir": self.old_path, "known_hosts": ["127.0.0.1:1234"]}],
            "download_limit": 100
        }))
        state_file(self.original / "sync.dat", {
            b"device": b"Video archive", b"folders": [{
                b"folder_id": 11, b"path": os.fsencode(self.old_path), b"ui_name": b"Share",
                b"key": {b"secret": secret, b"pub_key": self.key.public},
                b"fc": {b"db_name": b"share.db", b"delete_to_trash": 1},
            }],
        })
        state_file(self.original / "settings.dat", {b"peer_id": self.owner})
        (self.original / "sync.dat.new").write_bytes(b"interrupted write")
        (self.share / ".sync/ID").write_bytes(self.key.share + (11).to_bytes(8, "little"))
        (self.share / "ready").write_bytes(b"already complete")
        (self.share / "pending").write_bytes(self.old)
        (self.share / "not-local.rsls").write_bytes(b"")
        db_path = self.original / "share.db"
        with closing(sqlite3.connect(db_path)) as meta:
            meta.execute("CREATE TABLE meta(hash BLOB PRIMARY KEY, data BLOB)")
            with closing(sqlite3.connect(db_path.with_suffix(".files.db"))) if not inline else nullcontext(meta) as files:
                files.execute("CREATE TABLE files(path TEXT PRIMARY KEY, data BLOB)")
                old_hash, _ = self.metadata(meta, self.old)
                for name, data, state in (
                    (b"ready", b"already complete", 1), (b"pending", self.content, 1),
                    (b"gone", b"old deletion", 2), (b"bad", b"bad signature", 1),
                ):
                    digest, hashes = self.metadata(meta, data)
                    path = [name]
                    main = {b"path": path, b"state": state, b"type": 1, b"time": 100,
                            b"owner": self.owner, b"otime": 3, b"size": len(data),
                            b"mtime": 100, b"perm": 0o644, b"npieces": len(hashes),
                            b"hash": digest, b"write_times": 1}
                    sig = self.key.sign_manifest(main) if name != b"bad" else bytes(64)
                    fields = [(2, (1, state)), (3, (8, 100)), (4, (1, 1)), (6, (8, len(data))),
                              (7, (0, digest)), (8, (8, len(hashes))), (0x0A, (4, 0o644)),
                              (0x0B, (0, self.owner)), (0x0D, (0, sig)), (0x15, (8, 100)),
                              (0x1D, (0, self.key.hash_fn(encode(main)))), (0x1F, (8, 3)),
                              (0x20, (0, index_blob([(1, (0, name))]))), (0x32, (1, 1))]
                    if name == b"pending":
                        fields += [(0x0E, (8, 2)), (0x0F, (0, bitmap)), (0x13, (0, old_hash))]
                        self.partial = self.share / ".sync" / (sha(name + b"\0").hex().upper() + ".!sync")
                        if placeholder:
                            fields.append((0x26, (4, 0x100)))
                            self.partial = self.share / "pending.rsls"
                        self.partial.write_bytes(self.content[:32768] + b"X" * 32768)
                    files.execute("INSERT INTO files VALUES (?, ?)", (name.decode(), index_blob(fields)))
                files.commit()
            meta.commit()

    def metadata(self, db, data):
        hashes = [self.key.hash_fn(data[i:i + 32768]) for i in range(0, len(data), 32768)]
        pieces = b"".join(hashes)
        digest = self.key.hash_fn(pieces)
        info = {b"info": {b"pieces": pieces, b"length": len(data), b"piece length": 32768}}
        db.execute("INSERT OR IGNORE INTO meta VALUES (?, ?)", (digest, encode(info)))
        return digest, hashes

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "rustle_sync", "migrate",
                               str(self.original), str(self.output), "--map",
                               f"{self.old_path}={self.share}", "--config", str(self.config), *args],
                              capture_output=True, text=True, timeout=30)

    def verify_migration(self):
        before = {p: p.read_bytes() for root in (self.original, self.share) for p in root.rglob("*") if p.is_file()}
        preview = self.cli("--dry-run")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertFalse(self.output.exists())
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        for field in ("verified_pieces", "rejected_pieces", "partial_files", "unverified_index_rows", "tombstones", "indexed_files"):
            self.assertEqual(report[field], 1, field)
        for path, raw in before.items():
            self.assertEqual(path.read_bytes(), raw)
        with closing(Store(self.output)) as store:
            self.assertTrue(store.setting("paused"))
            self.assertEqual(store.setting("peer_id"), self.owner.hex())
            self.assertEqual(store.setting("transfer_rates"), {"dlrate": 100})
            self.assertEqual(store.setting("device_name"), "Video archive")
            config, = store.folders()
            self.assertEqual(config.hosts, ("127.0.0.1:1234",))
            folder = Folder(config, store, self.owner)
            self.assertEqual(set(folder.records), {(b"ready",), (b"gone",)})
            cache = folder.partials[(b"pending",)]
            self.assertEqual(cache.available(), {0})
            folder.scan()
            self.assertNotIn((b"pending",), folder.records)
            self.assertNotIn((b"not-local.rsls",), folder.records)
            self.assertEqual((self.share / "pending").read_bytes(), self.old)
            self.assertTrue(cache.save(1, self.content[32768:65536]))
            self.assertTrue(cache.save(2, self.content[65536:]))
            folder.finish_cached()
            self.assertEqual((self.share / "pending").read_bytes(), self.content)
            self.assertNotIn((b"pending",), folder.partials)
            self.assertEqual((self.share / ".sync/Archive/pending").read_bytes(), self.old)

    def test_import_preserves_receive_directories_and_share_file_ttl(self):
        self.fixture()
        settings = json.loads(self.config.read_text())
        directories = {
            "folders_storage_path": str(self.root / "receive-folders"),
            "files_default_path": str(self.root / "receive-files"),
        }
        for path in directories.values():
            Path(path).mkdir()
        settings.update(directories, share_file_ttl=3600, upload_limit=150)
        self.config.write_text(json.dumps(settings))

        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        with closing(Store(self.output)) as store:
            for name, path in directories.items():
                self.assertEqual(store.setting(name), path)
            self.assertEqual(store.setting("share_file_ttl"), 3600)
            self.assertEqual(store.setting("transfer_rates"), {"dlrate": 100, "ulrate": 150})

    def test_import_ab_inline_and_reuse_verified_piece(self):
        self.fixture(inline=True)
        self.verify_migration()

    def test_import_gh_read_only_and_resume_over_validated_predecessor(self):
        self.fixture(version=4, read_only=True)
        self.verify_migration()

    def test_import_recovers_unmarked_complete_pieces_from_sparse_staging(self):
        size = 32768
        self.content = b"A" * size + b"B" * size + b"C" * size + b"D" * size + b"last"
        self.fixture(bitmap=b"\x01")
        with self.partial.open("wb") as stage:
            stage.write(self.content[:size])
            stage.seek(2 * size)
            stage.write(b"X" * size)
            stage.write(b"D" * 12)
            stage.seek(4 * size)
            stage.write(self.content[4 * size:] + b"outside the signed file")
        before = {p: p.read_bytes() for root in (self.original, self.share) for p in root.rglob("*") if p.is_file()}

        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["verified_pieces"], 2)
        self.assertEqual(report["recovered_unmarked_pieces"], 1)
        self.assertNotIn("rejected_pieces", report)
        self.assertEqual({p: p.read_bytes() for root in (self.original, self.share)
                          for p in root.rglob("*") if p.is_file()}, before)
        with closing(Store(self.output)) as store:
            config, = store.folders()
            cache = Folder(config, store, self.owner).partials[(b"pending",)]
            self.assertEqual(cache.available(), {0, 4})
            self.assertEqual(cache.verified(4), b"last")
            self.assertEqual(cache.prefix(3), b"")

    def test_import_placeholder_still_requires_a_set_bitmap_bit(self):
        self.fixture(bitmap=b"\x01", placeholder=True)
        self.partial.write_bytes(self.content)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["verified_pieces"], 1)
        self.assertNotIn("recovered_unmarked_pieces", report)
        with closing(Store(self.output)) as store:
            config, = store.folders()
            cache = Folder(config, store, self.owner).partials[(b"pending",)]
            self.assertEqual(cache.available(), {0})

    def test_migration_rejects_invalid_guard_nonempty_output_and_pending_db(self):
        self.fixture()
        self.output.mkdir()
        keep = self.output / "keep"
        keep.write_bytes(b"untouched")
        self.assertIn("new or empty", self.cli().stderr)
        self.assertEqual(keep.read_bytes(), b"untouched")
        keep.unlink()
        wal = self.original / "share.db-wal"
        wal.write_bytes(b"pending")
        self.assertIn("pending SQLite", self.cli().stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        wal.unlink()
        (self.original / "sync.dat").write_bytes(b"broken")
        self.assertIn("No valid stopped state", self.cli().stderr)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_import_ciphertext_f_replica_resumes_using_encrypted_pieces(self):
        writer = StandardKey.generate(encrypted=True)
        key = StandardKey(writer.encrypt_key)
        state_file(self.original / "sync.dat", {b"folders": [{
            b"folder_id": 11, b"path": os.fsencode(self.old_path), b"ui_name": b"Ciphertext",
            b"key": {b"secret": key.key, b"pub_key": writer.public}, b"fc": {b"db_name": b"share.db"},
        }]})
        self.config.write_text("{}")
        (self.share / ".sync/ID").write_bytes(key.share + (11).to_bytes(8, "little"))
        info = encrypt_piece_metadata(lambda offset, size: self.content[offset:offset+size],
                                      len(self.content), 32768, writer.enc_key)
        digest = encrypted_meta_hash(info)
        wire = encrypt_manifest_main({b"path": [b"target"], b"type": 1, b"state": 1,
                                      b"size": len(self.content), b"npieces": 3, b"hash": digest,
                                      b"time": 100, b"mtime": 95, b"otime": 1, b"owner": self.owner,
                                      b"perm": 0o700}, writer.enc_key)
        name, = wire[b"path"]
        enc = encrypt_file_data(self.content, info, writer.enc_key)
        (self.share / ".sync" / (sha(name + b"\0").hex().upper() + ".!sync")).write_bytes(enc[:32768])
        with closing(sqlite3.connect(self.original / "share.db")) as db, db:
            db.execute("CREATE TABLE meta(hash BLOB PRIMARY KEY, data BLOB)")
            db.execute("CREATE TABLE files(path TEXT PRIMARY KEY, data BLOB)")
            db.execute("INSERT INTO meta VALUES (?, ?)", (digest, encode({b"info": info})))
            row = index_blob([
                (2, (1, 1)), (3, (8, 100)), (4, (1, 1)), (6, (8, len(enc))),
                (7, (0, digest)), (8, (8, 3)), (0x0A, (4, 0o644)), (0x0B, (0, self.owner)),
                (0x0C, (0, wire[b"epart"])), (0x0D, (0, writer.sign_manifest(wire))),
                (0x0E, (8, 1)), (0x0F, (0, b"\x01\0\0\0")),
                (0x1D, (0, sha(encode(wire)))), (0x1F, (8, 1)),
                (0x20, (0, index_blob([(1, (0, name))]))),
            ])
            db.execute("INSERT INTO files VALUES (?, ?)", (name.decode(), row))
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verified_pieces"], 1)
        with closing(Store(self.output)) as store:
            config, = store.folders()
            folder = Folder(config, store, self.owner)
            cache = folder.partials[(name,)]
            self.assertEqual(cache.available(), {0})
            self.assertTrue(cache.save(1, enc[32768:65536]))
            self.assertTrue(cache.save(2, enc[65536:]))
            folder.scan()
            folder.finish_cached()
            self.assertEqual((self.share / name.decode()).read_bytes(), enc)

    def test_import_def_selective_sync_preserves_selected_set(self):
        writer = StandardKey.generate(encrypted=True)
        key = StandardKey(writer.read_key)
        state_file(self.original / "sync.dat", {b"folders": [{
            b"folder_id": 12, b"path": os.fsencode(self.old_path), b"ui_name": b"EncryptedSelective",
            b"selective_sync": 1,
            b"key": {b"secret": key.key, b"pub_key": writer.public}, b"fc": {b"db_name": b"share.db"},
        }]})
        self.config.write_text("{}")
        (self.share / ".sync/ID").write_bytes(key.share + (12).to_bytes(8, "little"))

        hydrated = self.content
        partial = self.content[:50000]
        remote = self.content + b"remote"
        hydrated_info = encrypt_piece_metadata(
            lambda offset, size: hydrated[offset:offset+size], len(hydrated), 32768, writer.enc_key,
        )
        hydrated_digest = encrypted_meta_hash(hydrated_info)
        partial_info = encrypt_piece_metadata(
            lambda offset, size: partial[offset:offset+size], len(partial), 32768, writer.enc_key,
        )
        partial_digest = encrypted_meta_hash(partial_info)
        remote_info = encrypt_piece_metadata(
            lambda offset, size: remote[offset:offset+size], len(remote), 32768, writer.enc_key,
        )
        remote_digest = encrypted_meta_hash(remote_info)

        def make_entry(name, size, npieces, digest, extra=()):
            wire = encrypt_manifest_main({
                b"path": [name], b"type": 1, b"state": 1,
                b"size": size, b"npieces": npieces, b"hash": digest,
                b"time": 100, b"mtime": 95, b"otime": 1, b"owner": self.owner, b"perm": 0o644,
            } if size else {
                b"path": [name], b"type": 1, b"state": 1, b"size": 0,
                b"time": 100, b"mtime": 95, b"otime": 1, b"owner": self.owner, b"perm": 0o644,
            }, writer.enc_key)
            fields = [
                (2, (1, 1)), (3, (8, 100)), (4, (1, 1)), (5, (8, 95)), (6, (8, size)),
                (0x0A, (4, 0o644)), (0x0B, (0, self.owner)),
                (0x0C, (0, wire[b"epart"])), (0x0D, (0, writer.sign_manifest(wire))),
                (0x1E, (0, sha(encode(wire)))), (0x1F, (8, 1)),
                (0x20, (0, index_blob([(1, (0, name))]))),
            ]
            if size:
                fields.extend([(7, (0, digest)), (8, (8, npieces))])
            fields.extend(extra)
            return name.decode(), index_blob(fields)

        (self.share / "hydrated.bin").write_bytes(hydrated)
        (self.share / "empty.txt").write_bytes(b"")
        (self.share / ".sync" / (sha(b"partial.bin\0").hex().upper() + ".!sync")).write_bytes(partial[:32768])

        with closing(sqlite3.connect(self.original / "share.db")) as db, db:
            db.execute("CREATE TABLE meta(hash BLOB PRIMARY KEY, data BLOB)")
            db.execute("CREATE TABLE files(path TEXT PRIMARY KEY, data BLOB)")
            db.execute("INSERT INTO meta VALUES (?, ?)", (hydrated_digest, encode({b"info": hydrated_info})))
            db.execute("INSERT INTO meta VALUES (?, ?)", (partial_digest, encode({b"info": partial_info})))
            db.execute("INSERT INTO meta VALUES (?, ?)", (remote_digest, encode({b"info": remote_info})))
            rows = [
                make_entry(b"hydrated.bin", len(hydrated), 3, hydrated_digest),
                make_entry(b"empty.txt", 0, 0, None),
                make_entry(b"partial.bin", len(partial), 2, partial_digest,
                           extra=((0x0E, (8, 1)), (0x0F, (0, b"\x01\0\0\0")))),
                make_entry(b"remote_only.bin", len(remote), 3, remote_digest),
            ]
            db.executemany("INSERT INTO files VALUES (?, ?)", rows)

        dry = self.cli("--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        dry_report = json.loads(dry.stdout)
        self.assertTrue(dry_report["dry_run"])
        self.assertEqual(dry_report["selective_folders_need_review"], 1)

        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["selective_folders_need_review"], 1)
        self.assertEqual(report["indexed_files"], 1)
        self.assertEqual(report["indexed_entries"], 1)
        self.assertEqual(report["verified_pieces"], 1)

        with closing(Store(self.output)) as store:
            config, = store.folders()
            self.assertTrue(config.selective)
            self.assertEqual(config.selected, ("empty.txt", "hydrated.bin", "partial.bin"))
            self.assertNotIn("remote_only.bin", config.selected)

    def test_resume_will_not_overwrite_a_predecessor_modified_after_import(self):
        self.fixture(read_only=True)
        self.assertEqual(self.cli().returncode, 0)
        edited = b"edited after taking the snapshot"
        (self.share / "pending").write_bytes(edited)
        with closing(Store(self.output)) as store:
            config, = store.folders()
            folder = Folder(config, store, self.owner)
            cache = folder.partials[(b"pending",)]
            cache.save(1, self.content[32768:65536])
            cache.save(2, self.content[65536:])
            folder.scan()
            folder.finish_cached()
            self.assertEqual((self.share / "pending").read_bytes(), edited)
            self.assertIn((b"pending",), folder.partials)
