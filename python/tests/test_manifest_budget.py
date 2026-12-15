# SPDX-License-Identifier: MPL-2.0

import unittest
from unittest.mock import patch

from rustle_sync import manifest


class ManifestBudgetTests(unittest.TestCase):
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
