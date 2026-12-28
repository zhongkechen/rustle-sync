# SPDX-License-Identifier: MPL-2.0

"""Implementation-specific fault injection for offline encrypted recovery."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

from rustle_sync.decrypt import decrypt_replica
from rustle_sync.protocol import StandardKey


class OfflineDecryptTests(unittest.TestCase):
    def test_verifier_failure_is_propagated_before_decryption(self):
        # Black-box signed split-index recovery runs through e2e/run.py for
        # both targets. Retain this Python-only internal control-flow check.
        with TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "input"
            generator = Path(__file__).resolve().parents[2] / "e2e/split_index_fixture.py"
            result = subprocess.run([sys.executable, str(generator)],
                                    input=json.dumps({"root": str(fixture)}),
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, "Synthetic split-index fixture generation failed")
            key = (fixture / "key-d").read_text()
            output = root / "restored"
            # Use a genuinely signed replica and inject a verifier failure.
            with patch.object(StandardKey, "verify_manifest", side_effect=InvalidSignature) as verify:
                with patch("rustle_sync.decrypt.decrypt_path") as decrypt:
                    with self.assertRaises(InvalidSignature):
                        decrypt_replica(key, fixture / "share.db", fixture / "ciphertext", output)
                    verify.assert_called_once()
                    decrypt.assert_not_called()
            self.assertFalse(output.exists())
            self.assertFalse(list(root.glob(".rustle-restore-*")))


if __name__ == "__main__":
    unittest.main()
