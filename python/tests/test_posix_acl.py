# SPDX-License-Identifier: MPL-2.0

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from rustle_sync.codec import decode
from rustle_sync.encrypted import decrypt_manifest_main, encrypt_manifest_main
from rustle_sync.filesystem import directory_mtime, install_chunks
from rustle_sync.index import Folder
from rustle_sync.posix_acl import publication_acl, resolve_acl
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store


class PosixAclTests(unittest.TestCase):
    def test_signed_record_vectors(self):
        vectors = Path(__file__).resolve().parents[2] / "resources/test-vectors/posix-acl.json"
        for case in json.loads(vectors.read_text()):
            with self.subTest(name=case["name"]):
                main = decode(case["main"].encode())
                self.assertIsNone(resolve_acl(main, 0))
                expected = case["expected"]
                if expected == "invalid":
                    for mode in (1, 2):
                        with self.assertRaises(ValueError):
                            resolve_acl(main, mode)
                elif expected is None:
                    self.assertIsNone(resolve_acl(main, 1))
                else:
                    self.assertEqual(resolve_acl(main, 1), tuple(expected))
                    with self.assertRaises(ValueError):
                        resolve_acl(main, 2)

    def test_name_mapping_uses_local_ids_even_when_peer_numbers_differ(self):
        with TemporaryDirectory() as tmp:
            status = Path(tmp).stat()
        acl = [publication_acl(status, 2)]
        acl[0][b"uid"] ^= 1
        acl[0][b"gid"] ^= 1
        self.assertEqual(resolve_acl({b"acl": acl}, 2), (status.st_uid, status.st_gid))
        self.assertEqual(resolve_acl({b"acl": acl}, 1), (status.st_uid ^ 1, status.st_gid ^ 1))

    def test_failed_owner_change_keeps_previous_file(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "previous"
            path.write_bytes(b"original")
            before = path.stat()
            with patch("os.fchown", side_effect=PermissionError) as change_owner:
                with self.assertRaises(PermissionError):
                    install_chunks(root, (b"previous",), [b"replacement"], perm=0o640,
                                   owner=(before.st_uid ^ 1, before.st_gid))
            change_owner.assert_called_once()
            self.assertEqual(path.read_bytes(), b"original")
            self.assertTrue(os.path.samestat(before, path.stat()))
            self.assertEqual(list(root.iterdir()), [path])

    def test_directory_version_time_fallback_and_explicit_precedence(self):
        directory = {b"type": 2, b"time": 100}
        self.assertEqual(directory_mtime(directory), 100)
        directory[b"acl"] = [{b"type": 0, b"perm": 0o750}]
        self.assertEqual(directory_mtime(directory), 100)
        directory[b"mtime"] = 0
        self.assertEqual(directory_mtime(directory), 0)
        self.assertIsNone(directory_mtime({b"type": 1, b"time": 100}))
        self.assertIsNone(directory_mtime({b"type": 2}))

    def test_time_only_signed_directory_mtime_survives_child_install(self):
        with TemporaryDirectory() as tmp:
            # macOS may return a temporary path under the /var symlink.
            state = Path(tmp).resolve(strict=True)
            root = state / "share"
            root.mkdir()
            sender = StandardKey.generate(version=2)
            config = FolderConfig("fixture", sender.read_key, "share", str(root))
            store = Store(state / "state")
            try:
                store.put_folder(config)
                folder = Folder(config, store, b"R" * 20, posix_fs_acl_mode=0)
                self.assertTrue(folder.key.verify_public(sender.public))
                verifier = Ed25519PublicKey.from_public_bytes(sender.public)
                expected = 1700005000
                for kind, path in ((2, (b"nested",)), (1, (b"nested", b"child.txt"))):
                    main = {b"path": list(path), b"type": kind, b"state": 1, b"time": expected,
                            b"otime": kind, b"owner": b"S" * 20,
                            b"perm": 0o755 if kind == 2 else 0o644}
                    if kind == 1:
                        main.update({b"size": 0, b"npieces": 0})
                    signature = sender.sign_manifest(main)
                    folder.key.verify_manifest(verifier, signature, main)
                    self.assertTrue(folder.apply({b"main": main, b"sig": signature}, None))
                    if kind == 2:
                        self.assertEqual((root / "nested").stat().st_mtime_ns, expected * 10**9)
                    else:
                        self.assertTrue((root / "nested/child.txt").is_file())
                        self.assertNotEqual((root / "nested").stat().st_mtime_ns, expected * 10**9)
                        folder.restore_indexed_parent_mtime(path)
                        self.assertEqual((root / "nested").stat().st_mtime_ns, expected * 10**9)
            finally:
                store.close()

    def test_encrypted_acl_stays_inside_epart(self):
        key = bytes(range(16))
        for kind in (1, 2, 3):
            main = {b"path": [b"item"], b"time": 10, b"otime": 1, b"owner": bytes(20),
                    b"state": 1, b"type": kind, b"perm": 0o644,
                    b"acl": [{b"type": 0, b"perm": 0o640}]}
            if kind == 3:
                main[b"link"] = b""
            else:
                main[b"size"] = 0
            wire = encrypt_manifest_main(main, key)
            self.assertNotIn(b"acl", wire)
            self.assertEqual(decrypt_manifest_main(wire, key)[b"acl"], main[b"acl"])
