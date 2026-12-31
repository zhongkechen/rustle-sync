# SPDX-License-Identifier: MPL-2.0

import unittest
from unittest.mock import Mock, patch

from rustle_sync import manifest
from rustle_sync.protocol import StandardKey
from rustle_sync.tree import Tree


class ManifestBudgetTests(unittest.TestCase):
    def test_manifest_cursor_preserves_signed_path_order_and_exact_pages(self):
        for version in (2, 4):
            with self.subTest(version=version):
                key = StandardKey.generate(version=version)
                paths = [(b"a",), (b"a-else",), (b"ab",), (b"a\xff",),
                         (b"b",), (b"b", b"x"), (b"z",)]
                paths += [(b"a", f"file-{i:04d}".encode()) for i in range(600)]
                entries = {}
                for index, path in enumerate(reversed(paths), 1):
                    main = {b"path": list(path), b"state": 2 if index % 3 else 1,
                            b"type": 2 if len(path) == 1 else 1,
                            b"owner": bytes([9]) * 20, b"time": index, b"otime": index,
                            b"size": 0}
                    entries[path] = {b"main": main, b"sig": key.sign_manifest(main)}
                tree = Tree(entries, hash_fn=key.hash_fn, digest_size=key.digest_size)
                for queries in ([], [b"missing"],
                                [b"//a//file-0002/", b"b", b"/a/", b"a", b"ab", b"missing"],
                                [b"a", b"//", b"b/x"]):
                    prefixes = [tuple(part for part in raw.split(b"/") if part) for raw in queries]
                    expected = [entry for path, entry in sorted(entries.items())
                                if any(path[:len(prefix)] == prefix for prefix in prefixes)]
                    cursor = tree.manifest_cursor(queries)
                    self.assertEqual(cursor.remaining, len(expected))
                    actual = []
                    while cursor.remaining:
                        page = cursor.page(manifest.FILE_PAGE)
                        self.assertGreater(len(page), 0)
                        self.assertLessEqual(len(page), manifest.FILE_PAGE)
                        for entry in page:
                            key.verify_manifest(key.signer.public_key(), entry[b"sig"], entry[b"main"])
                        actual.extend(page)
                        self.assertEqual(cursor.remaining, len(expected) - len(actual))
                    self.assertEqual(list(map(manifest.encode, actual)), list(map(manifest.encode, expected)))
                    self.assertEqual(cursor.page(manifest.FILE_PAGE), [])
                    self.assertEqual(tree.query(queries), expected)

    def test_cumulative_page_budget(self):
        files = [{b"main": b"fixture"}]
        page = {b"files": files, b"m": b"files"}
        size = len(manifest.encode(page))
        for max_entries, max_bytes in ((1, size * 2), (2, size)):
            with self.subTest(entries=max_entries, size=max_bytes), patch.multiple(
                manifest, MAX_MANIFEST_ENTRIES=max_entries, MAX_MANIFEST_BYTES=max_bytes,
            ):
                budget = manifest.ManifestBudget()
                budget.add_page(page, files)
                with self.assertRaisesRegex(ValueError, "snapshot budget"):
                    budget.add_page(page, files)

    def test_incremental_terminal_directory_page_can_omit_more(self):
        def node(offset, children, **extra):
            return {b"nodes": {b"/": {
                b"offset": offset, b"file": bytes(20), b"children": children,
                **{k.encode(): v for k, v in extra.items()},
            }}}
        a, b = bytes([7]) * 20, bytes([8]) * 20
        tunnel = Mock()
        tunnel.expect.side_effect = [
            node(0, {b"a": a}, more=1),
            node(1, {b"b": b}),
        ]
        leaf, children = manifest.diff_node(
            tunnel, b"chan", (), manifest.sha(a + b), manifest.DiffBudget(),
        )
        self.assertEqual(leaf, bytes(20))
        self.assertEqual(children, {b"a": a, b"b": b})
        self.assertEqual(tunnel.message.call_count, 2)

    def test_omitted_more_does_not_accept_incomplete_directory(self):
        a, b = bytes([7]) * 20, bytes([8]) * 20
        tunnel = Mock()
        tunnel.expect.return_value = {b"nodes": {b"/": {
            b"offset": 0, b"file": bytes(20), b"children": {b"a": a},
        }}}
        with self.assertRaisesRegex(ValueError, "hashes differ"):
            manifest.diff_node(
                tunnel, b"chan", (), manifest.sha(a + b), manifest.DiffBudget(),
            )

    def test_invalid_more_still_rejected(self):
        digest = bytes([7]) * 20
        for invalid in (-1, b"0"):
            with self.subTest(more=invalid):
                tunnel = Mock()
                tunnel.expect.return_value = {b"nodes": {b"/": {
                    b"offset": 0, b"file": bytes(20),
                    b"children": {b"a": digest}, b"more": invalid,
                }}}
                with self.assertRaisesRegex(ValueError, "Invalid incremental directory page"):
                    manifest.diff_node(
                        tunnel, b"chan", (), manifest.sha(digest), manifest.DiffBudget(),
                    )
