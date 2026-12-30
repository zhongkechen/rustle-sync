# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
from subprocess import CompletedProcess
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from test_volume_restart import storage_lock_rejected


class StorageLockFixtureTests(unittest.TestCase):
    def test_only_storage_specific_failures_satisfy_the_predicate(self):
        for code, diagnostic, expected in (
            (1, b"Error: The storage directory is already in use\n", True),
            (1, b"Error: daemon storage is already in use\n", True),
            (1, b"Error: Address already in use (os error 98)", False),
            (1, b"Error: address already in use\nThe storage directory is already in use", False),
            (1, b"already in use", False),
            (0, b"The storage directory is already in use", False),
        ):
            with self.subTest(code=code, diagnostic=diagnostic):
                self.assertEqual(storage_lock_rejected(CompletedProcess([], code, b"", diagnostic)),
                                 expected)
