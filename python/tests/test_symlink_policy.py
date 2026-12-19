# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from rustle_sync.filesystem import link_destination
from rustle_sync.index import Folder
from rustle_sync.peer import apply_entries, remote_tree
from rustle_sync.protocol import StandardKey
from rustle_sync.store import FolderConfig, Store
from rustle_sync.tree import Tree


class SymlinkPathPolicyTests(unittest.TestCase):
    def test_relative_resolution_starts_at_link_parent(self):
        nested_link = (b"nested", b"alias")
        self.assertEqual(link_destination(nested_link, b"./../notes.txt"), (b"notes.txt",))
        self.assertEqual(link_destination(nested_link, b".."), ())
        self.assertIsNone(link_destination((b"alias",), b".."))
        self.assertIsNone(link_destination(nested_link, b"named/.."))
        self.assertIsNone(link_destination(nested_link, b"has\\separator"))
        self.assertIsNone(link_destination(nested_link, b"/"))

    def test_signed_metadata_and_absolute_link_do_not_abort_other_entries(self):
        for names in ((b"root_acl_entry",), (b"abs-link",), (b"root_acl_entry", b"abs-link")):
            with self.subTest(names=names), TemporaryDirectory() as directory:
                root = Path(directory).resolve() / "share"
                root.mkdir(mode=0o750)
                root_mode = stat.S_IMODE(root.stat().st_mode)
                key = StandardKey.generate(version=2)
                peer_id = b"P" * 20

                def signed(path, kind, fields):
                    main = {b"path": list(path), b"type": kind, b"state": 1, b"time": 1,
                            b"owner": peer_id, **fields}
                    return {b"main": main, b"sig": key.sign_manifest(main)}

                entries = {
                    (b"nested",): signed((b"nested",), 2, {b"perm": 0o750}),
                    (b"nested", b"contents"): signed((b"nested", b"contents"), 1, {b"size": 0}),
                    (b"rel-link",): signed((b"rel-link",), 3, {b"link": b"nested/contents"}),
                }
                targets = {b"root_acl_entry": b"", b"abs-link": os.fsencode(root / "nested/contents")}
                for name in names:
                    entries[name,] = signed((name,), 3, {b"link": targets[name]})
                tree = Tree(entries, hash_fn=key.hash_fn, digest_size=key.digest_size)
                tunnel = SimpleNamespace(
                    message=Mock(),
                    expect=Mock(side_effect=(
                        {b"nodes": {b"/": tree.node((), 0, 256)}},
                        {b"files": list(entries.values()), b"more": 0},
                    )),
                    wire=SimpleNamespace(content_limit=lambda **_: -1),
                )
                verifier = key.signer.public_key()
                received = remote_tree(tunnel, 1, verifier, tree.root)

                self.assertEqual(received.entries, entries, "verify the complete unmodified snapshot")
                store = Store(root.parent / "state")
                try:
                    config = FolderConfig("fixture", key.read_key, "share", str(root))
                    store.put_folder(config)
                    folder = Folder(config, store, b"R" * 20)
                    apply_entries(folder, tunnel, verifier, received.entries.values())
                    self.assertTrue((root / "nested/contents").is_file())
                    self.assertEqual(stat.S_IMODE((root / "nested").stat().st_mode), 0o750)
                    self.assertEqual(os.readlink(root / "rel-link"), "nested/contents")
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), root_mode)
                    for name in names:
                        self.assertFalse(os.path.lexists(root / os.fsdecode(name)))
                        self.assertNotIn((name,), folder.records)
                finally:
                    store.close()
