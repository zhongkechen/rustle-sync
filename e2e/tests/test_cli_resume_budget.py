# SPDX-License-Identifier: MPL-2.0

"""Check that the CLI traffic cap is shared, including partial writes."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from test_cli_resume import DownstreamBudget


class CliResumeBudgetTests(unittest.TestCase):
    def test_cap_covers_reconnections_and_failed_writes(self):
        budget = DownstreamBudget(10)
        first = Mock()
        self.assertFalse(budget.forward(first, b"1234"))
        first.sendall.assert_called_once_with(b"1234")

        # Even if sendall raises, part of the attempted write may already
        # have crossed the wire. Do not grant that budget again on retry.
        reset = Mock()
        reset.sendall.side_effect = BrokenPipeError
        with self.assertRaises(BrokenPipeError):
            budget.forward(reset, b"5678")

        second = Mock()
        self.assertTrue(budget.forward(second, b"90more"))
        second.sendall.assert_called_once_with(b"90")
        self.assertEqual(budget.used, budget.limit)

        exhausted = Mock()
        self.assertTrue(budget.forward(exhausted, b"no more"))
        exhausted.sendall.assert_not_called()
