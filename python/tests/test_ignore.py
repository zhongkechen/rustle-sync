# SPDX-License-Identifier: MPL-2.0

import unittest

from rustle_sync.ignore import IgnoreRules
from rustle_sync.tree import is_sync_path


class IgnoreRulesTests(unittest.TestCase):
    def test_documented_pattern_matching(self):
        content = (
            b"\xef\xbb\xbf# comment\r\n*.drop\r\n!keep-?.drop\r /private/// \nwhere/loc.bin\n"
            b"dir/*.skip\ndeep/**/leaf.mark\n /trailing-file///\n /root-only\n"
            b"one-?.txt\ntwo-??.txt\ncase-hit.txt\n\t#literal.txt\nbracket-[ab].txt\n"
        )
        rules = IgnoreRules(content + b"!ignored\nquiet/ignored\n\0after-nul\n")
        excluded = ("reject.drop", "dir/nested.drop", "keep-ab.drop", "private/reject", "where/loc.bin",
                    "dir/reject.skip", "deep/leaf.mark", "deep/a/b/leaf.mark", "trailing-file", "root-only",
                    "one-a.txt", "two-é.txt", "case-hit.txt", "#literal.txt", "bracket-[ab].txt", "quiet/ignored")
        included = ("keep-a.drop", "deep/private/nested", "deep/where/loc.bin", "dir/sub/inner.skip",
                    "other/deep/leaf.mark", "dir/root-only", "one-é.txt", "two-a.txt", "CASE-HIT.txt",
                    "bracket-a.txt", "after-nul")
        for name in excluded:
            with self.subTest(name=name):
                self.assertTrue(rules.excludes(tuple(name.encode().split(b"/"))))
        for name in included:
            with self.subTest(name=name):
                self.assertFalse(rules.excludes(tuple(name.encode().split(b"/"))))

        literal = IgnoreRules(b"[ab]\\?.txt\n")
        self.assertFalse(literal.excludes((b"a\\x.txt",)))
        self.assertTrue(literal.excludes((b"[ab]\\x.txt",)))
        self.assertFalse(is_sync_path((b"directory", b"transfer.!sync")))
        self.assertFalse(is_sync_path((b".SyncArchive", b"old.txt")))
