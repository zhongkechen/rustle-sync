# SPDX-License-Identifier: MPL-2.0

"""Offline ciphertext recovery from a volume with unrelated share types."""

from contextlib import closing
import json
import shutil
import sqlite3
import subprocess

from client_adapters import cli_invocation
from disk_contract import data, decode, encode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


class MixedReplicaRecoveryTests(DaemonTestCase):
    @requires_version("v3", feature="encrypted-replicas")
    def test_offline_decrypt_with_unrelated_advanced_share(self):
        source = self.start_node("writer", command=self.peer_command)
        replica = self.start_node("replica")
        # Persist the Advanced row first, as an independent, live share.
        advanced_path = replica.root / "advanced"
        advanced_path.mkdir()
        advanced_id = replica.control("advanced_create", path=str(advanced_path))["id"]
        unrelated_file = advanced_path / "keep.txt"
        unrelated_file.write_bytes(b"unrelated advanced data")
        wrong_path = replica.root / "unrelated"
        wrong_path.mkdir()
        wrong_share = replica.control("share_create", path=str(wrong_path), force=True,
                                      encrypted=True, searchlan=False)
        owner = source.control("share_create", path=str(source.share), force=True,
                               encrypted=True, searchlan=False)
        payload = b"authorized recovery payload" * 4096
        write(source, "private.bin", payload)
        folder = replica.http("POST", "folders", {"path": str(replica.share),
                              "secret": owner["encryptsecret"], "searchlan": False})
        fid = folder["id"]
        self.assertEqual(folder["secrettype"], "F")
        replica.connect(fid, source)

        def committed():
            for path, raw, stamp in data(replica, "SELECT path,entry,stamp FROM files WHERE folder=?", (fid,)):
                main = decode(raw)[b"main"]
                if main[b"state"] == 1 and main[b"type"] == 1 and stamp is not None:
                    encrypted = replica.share / path.decode("ascii")
                    if encrypted.is_file() and encrypted.stat().st_size == len(payload):
                        return encrypted
            return None

        wait_for("ciphertext file committed", 25, committed)
        encrypted = committed()
        source.stop()
        replica.stop()
        db_path = replica.state / "rustle-sync.sqlite3"
        before = db_path.read_bytes(), encrypted.read_bytes()
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            configs = {id: json.loads(raw) for id, raw in db.execute("SELECT id,config FROM folders")}
        self.assertEqual(configs[advanced_id]["key"], "")
        self.assertEqual(configs[fid]["key"], owner["encryptsecret"])

        def restore(secret, output, database=replica.state):
            # The CLI accepts a file path, including the POSIX stdin descriptor.
            # Supply the disposable key via a pipe, not a plaintext file or argv.
            return subprocess.run(cli_invocation(self.command, "decrypt", "--key-file", "/dev/stdin",
                                                 str(database), str(replica.share), str(output)),
                                  cwd=self.root, input=secret, capture_output=True, text=True, timeout=20)

        for kind, secret in (("d", owner["secret"]), ("e", owner["rosecret"])):
            output = self.root / f"restored-{kind}"
            result = restore(secret, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(output.iterdir()), [output / "private.bin"])
            self.assertEqual((output / "private.bin").read_bytes(), payload)

        output = self.root / "rejected"
        for secret in (owner["encryptsecret"], wrong_share["secret"], wrong_share["rosecret"]):
            self.assertNotEqual(restore(secret, output).returncode, 0)
            self.assertFalse(output.exists())

        # Corrupt only the live manifest signature in a disposable offline copy.
        tampered = self.root / "tampered.sqlite3"
        shutil.copyfile(db_path, tampered)
        with closing(sqlite3.connect(tampered)) as db, db:
            [(path, raw)] = db.execute("SELECT path,entry FROM files WHERE folder=?", (fid,))
            entry = decode(raw)
            sig = entry[b"sig"]
            entry[b"sig"] = bytes([sig[0] ^ 1]) + sig[1:]
            db.execute("UPDATE files SET entry=? WHERE folder=? AND path=?", (encode(entry), fid, path))
        self.assertNotEqual(restore(owner["rosecret"], output, tampered).returncode, 0)
        self.assertFalse(output.exists())
        self.assertFalse(list(self.root.glob(".rustle-restore-*")))
        self.assertEqual((db_path.read_bytes(), encrypted.read_bytes()), before)
        self.assertEqual(unrelated_file.read_bytes(), b"unrelated advanced data")
