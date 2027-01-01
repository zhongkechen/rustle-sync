# SPDX-License-Identifier: MPL-2.0
"""Import and exercise shared primitives without enabling the Windows daemon."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rustle_sync import filesystem, pieces, posix_acl
from rustle_sync.codec import sha
from rustle_sync.protocol import StandardKey
from rustle_sync.tree import Tree


class PortableSyncPrimitivesTests(unittest.TestCase):
    def test_signed_metadata_and_bitmap_without_opening_state(self):
        key = StandardKey.generate(version=2)
        data = b"fixture"
        hashes = sha(data)
        path = (b"file",)
        main = {b"path": list(path), b"size": len(data), b"hash": sha(hashes),
                b"npieces": 1, b"type": 1, b"state": 1, b"owner": b"x" * 20,
                b"time": 1, b"otime": 1}
        entry = {b"main": main, b"sig": key.sign_manifest(main)}
        key.verify_manifest(key.signer.public_key(), entry[b"sig"], main)
        info = {b"length": len(data), b"piece length": len(data), b"pieces": hashes}
        pieces.validate_metadata(main, info, hash_fn=key.hash_fn, digest_size=key.digest_size)
        self.assertEqual(Tree({path: entry}).query([b"file"]), [entry])
        self.assertEqual(pieces.piece_bitmap(1, {0}), b"\x80")
        with self.assertRaisesRegex(ValueError, "does not match"):
            pieces.validate_metadata(main, {**info, b"pieces": sha(b"other")})

    def test_unimplemented_windows_storage_and_acl_fail_before_io(self):
        # Native Windows exercises its actual branches. Unix also exercises
        # only the explicit unavailable guards, not simulated Windows IO.
        with tempfile.TemporaryDirectory() as work, \
                patch.object(pieces, "_POSIX_CACHE_AVAILABLE", False), \
                patch.object(posix_acl, "_POSIX_ACL_AVAILABLE", False):
            with self.assertRaisesRegex(NotImplementedError, "piece-cache storage"):
                pieces.PieceCache(Path(work), {}, {})
            self.assertIsNone(posix_acl.publication_acl(None, 0))
            with self.assertRaisesRegex(NotImplementedError, "POSIX ownership"):
                posix_acl.publication_acl(None, 1)
            record = {b"type": 0, b"perm": 0o644, b"uid": 7, b"gid": 9,
                      b"un": b"user", b"gn": b"group"}
            self.assertIsNone(posix_acl.resolve_acl({b"acl": [record]}, 0))
            for mode in (1, 2):
                with self.assertRaisesRegex(NotImplementedError, "POSIX ownership"):
                    posix_acl.resolve_acl({b"acl": [record]}, mode)
            with self.assertRaisesRegex(NotImplementedError, "POSIX ownership"):
                posix_acl.apply_owner(-1, (7, 9))
            self.assertEqual(list(Path(work).iterdir()), [])

    def test_exclusive_rename_does_not_load_libc_on_windows(self):
        with patch.object(filesystem.sys, "platform", "win32"), \
                patch.object(filesystem.ctypes, "CDLL", side_effect=AssertionError("libc loaded")) as cdll:
            self.assertIsNone(filesystem._exclusive_rename())
            cdll.assert_not_called()

    def test_native_windows_does_not_import_unix_only_modules(self):
        if os.name == "nt":
            self.assertIsNone(filesystem._EXCLUSIVE_RENAME)
            self.assertFalse(pieces._POSIX_CACHE_AVAILABLE)
            self.assertFalse(posix_acl._POSIX_ACL_AVAILABLE)
            self.assertNotIn("fcntl", vars(pieces))
            self.assertNotIn("pwd", vars(posix_acl))
            self.assertNotIn("grp", vars(posix_acl))
        else:
            self.assertTrue(pieces._POSIX_CACHE_AVAILABLE)
            self.assertTrue(posix_acl._POSIX_ACL_AVAILABLE)
