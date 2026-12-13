# SPDX-License-Identifier: MPL-2.0

import unittest

from rustle_sync.codec import decode_prefix, encode
from rustle_sync.protocol import MAX_SUBSTREAM_BUFFER, SESSION_BUFFER_BUDGET, check_substream_budget


class ResourceBudgetTests(unittest.TestCase):
    def test_bencode_budget_counts_keys_and_nested_values(self):
        value = {b"list": [7]}
        encoded = encode(value)
        self.assertEqual(decode_prefix(encoded, max_nodes=4), (value, len(encoded)))
        with self.assertRaisesRegex(ValueError, "node limit"):
            decode_prefix(encoded, max_nodes=3)

    def test_substream_budget_accounts_for_other_channels(self):
        check_substream_budget(1, 1, SESSION_BUFFER_BUDGET - 1)
        with self.assertRaisesRegex(ValueError, "Session substream buffer budget"):
            check_substream_budget(1, 1, SESSION_BUFFER_BUDGET)
        with self.assertRaisesRegex(ValueError, "Substream buffer"):
            check_substream_budget(MAX_SUBSTREAM_BUFFER, 1, MAX_SUBSTREAM_BUFFER)
