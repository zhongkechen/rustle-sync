# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from cli_helpers import SNAPSHOT_CHANGED, cli_output, wait_for_cli_list
    from sync_scenarios import WaitTimeout


def result(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["rustle-sync", "cli", "list"], code, stdout, stderr)


class CliPollingTests(unittest.TestCase):
    def test_only_identified_snapshot_error_retries_then_requires_matching_listing(self):
        run = Mock(side_effect=[
            result(1, stderr=SNAPSHOT_CHANGED + "\n"),
            result(stdout="unrelated"),
            result(stdout="wanted"),
        ])
        with patch("sync_scenarios.time.sleep") as sleep:
            wait_for_cli_list("wanted path", 15,
                              lambda: "wanted" in cli_output(run(), polling=True))
        self.assertEqual(run.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_timeout_preserves_last_snapshot_error(self):
        run = Mock(side_effect=[result(1, stderr=SNAPSHOT_CHANGED), result(stdout="unrelated")])
        with patch("sync_scenarios.time.monotonic", side_effect=[0, 1, 15]), \
                patch("sync_scenarios.time.sleep") as sleep:
            with self.assertRaisesRegex(WaitTimeout, "Timed out waiting for wanted path.*" + SNAPSHOT_CHANGED):
                wait_for_cli_list("wanted path", 15,
                                  lambda: "wanted" in cli_output(run(), polling=True))
        self.assertEqual(run.call_count, 2)
        sleep.assert_called_once()

    def test_other_errors_never_retry_or_accept_partial_stdout(self):
        for failed in [
            result(1, stderr="authentication rejected"),
            result(1, stderr="Manifest signature did not verify"),
            result(1, stderr=SNAPSHOT_CHANGED + "\nUnexpected second error"),
            result(1, stdout="wanted", stderr=SNAPSHOT_CHANGED),
            result(2, stderr=SNAPSHOT_CHANGED),
            result(-11, stderr=SNAPSHOT_CHANGED),
        ]:
            with self.subTest(code=failed.returncode, stderr=failed.stderr):
                run = Mock(return_value=failed)
                with patch("sync_scenarios.time.sleep") as sleep:
                    with self.assertRaisesRegex(AssertionError, "CLI operation failed"):
                        wait_for_cli_list("wanted path", 15,
                                          lambda: "wanted" in cli_output(run(), polling=True))
                run.assert_called_once()
                sleep.assert_not_called()

    def test_nonpolling_list_stays_strict(self):
        with self.assertRaisesRegex(AssertionError, SNAPSHOT_CHANGED):
            cli_output(result(1, stderr=SNAPSHOT_CHANGED))

    def test_credentials_never_leak_in_diagnostics(self):
        key = "secret-key-for-test-only"
        for output in [result(1, stderr=SNAPSHOT_CHANGED + key), result(0, stdout=key)]:
            with self.assertRaisesRegex(AssertionError, "^CLI exposed share credentials$") as caught:
                cli_output(output, protected_keys=(key,), polling=True)
            self.assertNotIn(key, str(caught.exception))

    def test_mutation_and_unexpected_failures_explain_stderr(self):
        self.assertEqual(cli_output(result(1, stderr="Read only"), expected_error="read only"), "")
        with self.assertRaisesRegex(AssertionError, "signed entry rejected"):
            cli_output(result(1, stderr="signed entry rejected"), expected_error="read only")
        with self.assertRaisesRegex(AssertionError, "connection refused"):
            cli_output(result(1, stderr="connection refused"))


if __name__ == "__main__":
    unittest.main()
