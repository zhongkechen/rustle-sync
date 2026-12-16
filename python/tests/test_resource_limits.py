# SPDX-License-Identifier: MPL-2.0

import unittest
import zlib

from rustle_sync.codec import decode_prefix, encode
from rustle_sync.peer import MAX_PENDING_OFFER_BYTES, MAX_PENDING_OFFER_ENTRIES, PendingOffers
from rustle_sync.protocol import MAX_SUBSTREAM_BUFFER, SESSION_BUFFER_BUDGET, check_substream_budget, decode_record_sized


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


    def test_pending_offers_account_for_entries_and_decoded_size(self):
        queue = PendingOffers()
        message = {b"m": b"files", b"files": [{b"fixture": b"x" * 256}]}
        raw = encode(message)
        value, size = decode_record_sized(zlib.compress(raw))
        self.assertEqual((value, size), (message, len(raw)))
        # Nine small legitimate batches are still below both aggregate caps.
        for _ in range(9):
            queue.push(None, value[b"files"], size)
        self.assertEqual((queue.entries, queue.bytes), (9, 9 * size))
        while queue:
            queue.pop()
        self.assertEqual((queue.entries, queue.bytes), (0, 0))

        queue.push(None, [], size)
        self.assertFalse(queue)
        queue.check_capacity(MAX_PENDING_OFFER_ENTRIES, MAX_PENDING_OFFER_BYTES)
        with self.assertRaises(ValueError):
            queue.check_capacity(MAX_PENDING_OFFER_ENTRIES + 1, size)
        with self.assertRaises(ValueError):
            queue.check_capacity(1, MAX_PENDING_OFFER_BYTES + 1)
