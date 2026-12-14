# SPDX-License-Identifier: MPL-2.0

import unittest

from rustle_sync.filesystem import link_destination


class SymlinkPathPolicyTests(unittest.TestCase):
    def test_relative_resolution_starts_at_link_parent(self):
        nested_link = (b"nested", b"alias")
        self.assertEqual(link_destination(nested_link, b"./../notes.txt"), (b"notes.txt",))
        self.assertEqual(link_destination(nested_link, b".."), ())
        self.assertIsNone(link_destination((b"alias",), b".."))
        self.assertIsNone(link_destination(nested_link, b"named/.."))
        self.assertIsNone(link_destination(nested_link, b"has\\separator"))
        self.assertIsNone(link_destination(nested_link, b"/"))
