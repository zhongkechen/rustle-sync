# SPDX-License-Identifier: MPL-2.0

import unittest

from rustle_sync.tree import newer


def empty_file(owner, time, state):
    return {b"main": {
        b"owner": owner * 20, b"time": time, b"type": 1,
        b"state": state, b"size": 0, b"perm": 0o644,
    }}


class VersionOrderTests(unittest.TestCase):
    def test_zero_length_deletion_only_wins_at_equal_time_or_when_newer(self):
        deleted = empty_file(b"a", 20, 2)
        for timestamp in (10, 20, 30):
            with self.subTest(timestamp=timestamp):
                live = empty_file(b"b", timestamp, 1)
                self.assertEqual(newer(deleted, live), timestamp <= 20)
                self.assertEqual(newer(live, deleted), timestamp > 20)
