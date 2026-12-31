# SPDX-License-Identifier: MPL-2.0

"""Black-box offline recovery of a synthetic, signed split-replica index."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from client_adapters import cli_invocation
from fixtures import DaemonTestCase
from profiles import requires_version


class SplitIndexRecoveryTests(DaemonTestCase):
    def fixture(self, *, link="../empty"):
        self.input = self.root / "input # % 雪"
        self.replica = self.input / "ciphertext"
        self.database = self.input / "share.db"
        self.output = self.root / "restored"
        generated = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("split_index_fixture.py"))],
            input=json.dumps({"root": str(self.input), "link": link}),
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(generated.returncode, 0, "Synthetic split-index fixture generation failed")
        self.encrypted_file = self.input / json.loads(generated.stdout)["encrypted_file"]

    def cli(self, key="key-e", public="signing-public"):
        options = [] if public is None else ["--public-key-file", str(self.input / public)]
        return subprocess.run(
            cli_invocation(self.command, "decrypt", "--key-file", str(self.input / key),
                           *options, str(self.database), str(self.replica), str(self.output)),
            cwd=self.root, capture_output=True, text=True, timeout=20,
        )

    def snapshot(self):
        return {p.relative_to(self.input): (sha256(p.read_bytes()).hexdigest() if p.is_file() else None,
                                           p.stat().st_mode)
                for p in self.input.rglob("*")}

    def assert_rejected(self, result, diagnostic=None):
        self.assertNotEqual(result.returncode, 0, "Recovery unexpectedly succeeded")
        if diagnostic is not None:
            self.assertIn(diagnostic, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".rustle-restore-*")))

    @requires_version("v2", feature="encrypted-replicas", peer_fixture="synthetic offline signed split index")
    def test_restore_split_index_with_d_and_e(self):
        self.fixture()
        before = self.snapshot()
        for key, public in (("key-e", "signing-public"), ("key-d", None)):
            with self.subTest(key=key):
                self.output = self.root / f"restored-{key}"
                if key == "key-d":
                    self.output.mkdir()  # Also support an existing empty destination.
                result = self.cli(key, public)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    {p.relative_to(self.output).as_posix() for p in self.output.rglob("*")},
                    {"empty", "nested", "nested/机密.bin", "nested/link"},
                )
                self.assertEqual((self.output / "nested/机密.bin").read_bytes(), bytes(range(256)) * 300)
                self.assertEqual((self.output / "empty").read_bytes(), b"")
                self.assertEqual(os.readlink(self.output / "nested/link"), "../empty")
                self.assertEqual((self.output / "nested/机密.bin").stat().st_mode & 0o777, 0o600)
                self.assertFalse((self.output / "deleted").exists())
                self.assertEqual(self.snapshot(), before)
                self.assertFalse(list(self.root.glob(".rustle-restore-*")))

    @requires_version("v2", feature="encrypted-replicas", peer_fixture="synthetic offline signed split index")
    def test_split_index_requires_share_bound_public_key_for_e(self):
        self.fixture()
        before = self.snapshot()
        self.assert_rejected(self.cli(public=None), "--public-key-file")
        self.assert_rejected(self.cli(public="wrong-public"), "does not match")
        self.assertEqual(self.snapshot(), before)

    @requires_version("v2", feature="encrypted-replicas", peer_fixture="synthetic offline signed split index")
    def test_split_index_rejects_wrong_keys_and_corrupted_ciphertext(self):
        self.fixture()
        before = self.snapshot()
        self.assert_rejected(self.cli("key-f", None))
        self.assert_rejected(self.cli("key-wrong", "wrong-public"), "does not match")
        self.assertEqual(self.snapshot(), before)
        raw = self.encrypted_file.read_bytes()
        self.encrypted_file.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        corrupted = self.snapshot()
        self.assert_rejected(self.cli(), "piece verification")
        self.assertEqual(self.snapshot(), corrupted)

    @requires_version("v2", feature="encrypted-replicas", peer_fixture="synthetic offline signed split index")
    def test_split_index_rejects_nonempty_output_pending_wal_and_escaping_link(self):
        self.fixture(link="../../outside")
        before = self.snapshot()
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_bytes(b"don't touch")
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("new or empty", result.stderr)
        self.assertEqual(sentinel.read_bytes(), b"don't touch")
        self.assertEqual(list(self.output.iterdir()), [sentinel])
        self.assertEqual(self.snapshot(), before)
        sentinel.unlink()

        wal = self.database.with_name(self.database.name + "-wal")
        wal.write_bytes(b"pending")
        pending = self.snapshot()
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pending SQLite", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.snapshot(), pending)
        wal.unlink()

        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(list(self.root.glob(".rustle-restore-*")))
