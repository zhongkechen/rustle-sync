# SPDX-License-Identifier: MPL-2.0

"""Unit tests for direct-upgrade retry backoff."""

import unittest

from rustle_sync.daemon import Node


class RetryBackoffTests(unittest.TestCase):
    def test_direct_upgrade_delay_backs_off_to_five_minutes(self):
        node = Node.__new__(Node)
        node.direct_upgrade_interval = 10.0
        self.assertEqual(
            [node._direct_upgrade_delay(n) for n in range(7)],
            [10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0],
        )
        node.direct_upgrade_interval = 0.0
        self.assertEqual(node._direct_upgrade_delay(3), 0.0)
        node.direct_upgrade_interval = 600.0
        self.assertEqual(node._direct_upgrade_delay(2), 600.0)
