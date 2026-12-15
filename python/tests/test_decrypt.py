# SPDX-License-Identifier: MPL-2.0

"""Offline encrypted replica recovery using generated keys and synthetic index fixtures."""

from contextlib import closing
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

from rustle_sync.codec import encode
from rustle_sync.decrypt import decrypt_replica
from rustle_sync.encrypted import encrypt_file_data, encrypt_manifest_main, encrypt_piece_metadata, encrypted_meta_hash
from rustle_sync.protocol import StandardKey


def index_field(tag, value, width=1):
    if isinstance(value, bytes):
        return bytes((1, tag)) + len(value).to_bytes(4, "little") + value
    return bytes((2 + (width.bit_length() - 1), tag)) + value.to_bytes(width, "little")


class OfflineDecryptTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.replica = self.root / "ciphertext"
        self.replica.mkdir()
        self.key = StandardKey.generate(encrypted=True)
        self.key_file = self.root / "key"
        self.key_file.write_text(self.key.read_key)
        self.public_key_file = self.root / "signing-public"
        self.public_key_file.write_text(self.key.public.hex())
        self.db = self.root / "share.db"
        self.output = self.root / "restored"

    def cli(self, *, with_public=True):
        command = os.environ.get("RUSTLE_SYNC_DECRYPT_TEST_COMMAND")
        prefix = shlex.split(command) if command else [sys.executable, "-m", "rustle_sync"]
        public = ["--public-key-file", str(self.public_key_file)] if with_public else []
        return subprocess.run(
            [*prefix, "decrypt", "--key-file", str(self.key_file), *public,
             str(self.db), str(self.replica), str(self.output)],
            capture_output=True, text=True, timeout=20,
        )

    def fixture(self, link=b"../empty"):
        (self.replica / ".sync").mkdir()
        (self.replica / ".sync/ID").write_bytes(self.key.share + bytes(8))
        binary = bytes(range(256)) * 300
        items = (
            ((b"empty",), 1, b"", 1),
            ((b"nested",), 2, b"", 1),
            ((b"nested", "机密.bin".encode()), 1, binary, 1),
            ((b"nested", b"link"), 3, link, 1),
            ((b"deleted",), 1, b"", 2),
        )
        with closing(sqlite3.connect(self.db)) as data, closing(sqlite3.connect(self.db.with_suffix(".files.db"))) as index:
            data.execute("CREATE TABLE meta(hash BLOB PRIMARY KEY, data BLOB)")
            index.execute("CREATE TABLE files(path TEXT PRIMARY KEY, data BLOB)")
            for path, kind, payload, state in items:
                m = {b"path": path, b"type": kind, b"state": state, b"time": 456, b"otime": 1,
                     b"owner": bytes(20), b"size": len(payload), b"link": payload, b"mtime": 123}
                info = None
                if kind == 1 and payload:
                    info = encrypt_piece_metadata(lambda offset, count: payload[offset:offset + count],
                                                  len(payload), 32768, self.key.enc_key)
                    m.update({b"hash": encrypted_meta_hash(info), b"npieces": len(info[b"pieces"]) // 20})
                    data.execute("INSERT INTO meta VALUES (?, ?)", (m[b"hash"], encode({b"info": info})))
                wire = encrypt_manifest_main(m, self.key.enc_key)
                parts = wire[b"path"]
                target = self.replica.joinpath(*(part.decode() for part in parts))
                if state == 1:
                    if kind == 2:
                        target.mkdir()
                    elif info:
                        target.write_bytes(encrypt_file_data(payload, info, self.key.enc_key))
                        self.encrypted_file = target
                    else:
                        target.touch()
                nested = b"1SFE\0" + b"".join(index_field(1, part) for part in parts)
                disk_kind = 4 if kind == 3 or kind == 1 and not payload else kind
                fields = [(2, state, 1), (3, m[b"time"], 8), (4, disk_kind, 1),
                          (0x0B, wire[b"owner"], 1), (0x0C, wire[b"epart"], 1),
                          (0x0D, self.key.sign_manifest(wire), 1),
                          (0x1F, wire[b"otime"], 8), (0x20, nested, 1)]
                if b"perm" in wire:
                    fields += [(0x0A, wire[b"perm"], 4)]
                if info:
                    fields += [(6, len(payload), 8), (7, m[b"hash"], 1), (8, m[b"npieces"], 8)]
                index.execute("INSERT INTO files VALUES (?, ?)", (b"/".join(parts).decode(),
                              b"1SFE\0" + b"".join(index_field(*item) for item in fields)))
            data.commit()
            index.commit()
        return binary

    def test_restore_split_index_with_d_and_e(self):
        data = self.fixture()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for secret, directory in ((self.key.read_key, "restore-e"), (self.key.key.decode(), "restore-d")):
            self.key_file.write_text(secret)
            self.output = self.root / directory
            self.output.mkdir()
            result = self.cli(with_public=secret.startswith("E"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((self.output / "nested/机密.bin").read_bytes(), data)
            self.assertEqual((self.output / "empty").read_bytes(), b"")
            self.assertEqual(os.readlink(self.output / "nested/link"), "../empty")
            self.assertEqual((self.output / "nested/机密.bin").stat().st_mode & 0o777, 0o600)
            self.assertFalse((self.output / "deleted").exists())
        for p, value in before.items():
            if p != self.key_file:
                self.assertEqual(p.read_bytes(), value)

    def test_e_requires_a_share_bound_public_key_for_split_index(self):
        self.fixture()
        result = self.cli(with_public=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--public-key-file", result.stderr)
        self.assertFalse(self.output.exists())

        self.public_key_file.write_text(StandardKey.generate(encrypted=True).public.hex())
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stderr)
        self.assertFalse(self.output.exists())

    def test_verifier_failure_is_propagated_before_decryption(self):
        self.fixture()
        # Use a genuinely signed replica and inject a verifier failure. Check the
        # control-flow contract without constructing an altered replica.
        with patch.object(StandardKey, "verify_manifest", side_effect=InvalidSignature) as verify:
            with patch("rustle_sync.decrypt.decrypt_path") as decrypt:
                with self.assertRaises(InvalidSignature):
                    decrypt_replica(self.key.key, self.db, self.replica, self.output)
                verify.assert_called_once()
                decrypt.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".rustle-restore-*")))

    def test_f_and_mismatched_keys_and_corrupt_data_do_not_export(self):
        self.fixture()
        for secret in (self.key.encrypt_key, StandardKey.generate(encrypted=True).read_key):
            self.key_file.write_text(secret)
            self.assertNotEqual(self.cli().returncode, 0)
            self.assertFalse(self.output.exists())
        self.key_file.write_text(self.key.read_key)
        raw = self.encrypted_file.read_bytes()
        self.encrypted_file.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("piece verification", result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".rustle-restore-*")))

    def test_rejects_nonempty_output_pending_wal_and_escaping_link(self):
        self.fixture(link=b"../../outside")
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_bytes(b"don't touch")
        self.assertIn("new or empty", self.cli().stderr)
        self.assertEqual(sentinel.read_bytes(), b"don't touch")
        sentinel.unlink()
        wal = Path(str(self.db) + "-wal")
        wal.write_bytes(b"pending")
        self.assertIn("pending SQLite", self.cli().stderr)
        wal.unlink()
        self.assertIn("outside the restored directory", self.cli().stderr)
        self.assertEqual(list(self.output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
