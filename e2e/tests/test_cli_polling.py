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


RUST_SNAPSHOT_CHANGED = "Error: signed manifests differ from the advertised folder root"


def result(code=0, stdout="", stderr="", *, operation="list"):
    return subprocess.CompletedProcess(["rustle-sync", "cli", operation], code, stdout, stderr)


class CliPollingTests(unittest.TestCase):
    def test_only_identified_snapshot_error_retries_then_requires_matching_listing(self):
        for diagnostic in (SNAPSHOT_CHANGED, RUST_SNAPSHOT_CHANGED):
            with self.subTest(diagnostic=diagnostic):
                run = Mock(side_effect=[
                    result(1, stderr=diagnostic + "\n"),
                    result(stdout="unrelated"),
                    result(stdout="wanted"),
                ])
                with patch("sync_scenarios.time.sleep") as sleep:
                    wait_for_cli_list("wanted path", 15,
                                      lambda: "wanted" in cli_output(run(), polling=True))
                self.assertEqual(run.call_count, 3)
                self.assertEqual(sleep.call_count, 2)

    def test_timeout_preserves_last_snapshot_error(self):
        for diagnostic in (SNAPSHOT_CHANGED, RUST_SNAPSHOT_CHANGED):
            with self.subTest(diagnostic=diagnostic):
                run = Mock(return_value=result(1, stderr=diagnostic))
                with patch("sync_scenarios.time.monotonic", side_effect=[0, 1, 15]), \
                        patch("sync_scenarios.time.sleep") as sleep:
                    with self.assertRaisesRegex(WaitTimeout, "Timed out waiting for wanted path.*" + diagnostic):
                        wait_for_cli_list("wanted path", 15,
                                          lambda: "wanted" in cli_output(run(), polling=True))
                self.assertEqual(run.call_count, 2)
                sleep.assert_called_once()

    def test_other_errors_never_retry_or_accept_partial_stdout(self):
        for diagnostic in (SNAPSHOT_CHANGED, RUST_SNAPSHOT_CHANGED):
            for failed in [
                result(1, stderr="authentication rejected"),
                result(1, stderr="Manifest signature did not verify"),
                result(1, stderr=diagnostic + "\nUnexpected second error"),
                result(1, stderr="unexpected prefix " + diagnostic),
                result(1, stdout="wanted", stderr=diagnostic),
                result(2, stderr=diagnostic),
                result(-11, stderr=diagnostic),
            ]:
                with self.subTest(code=failed.returncode, stderr=failed.stderr):
                    run = Mock(return_value=failed)
                    with patch("sync_scenarios.time.sleep") as sleep:
                        with self.assertRaisesRegex(AssertionError, "CLI operation failed"):
                            wait_for_cli_list("wanted path", 15,
                                              lambda: "wanted" in cli_output(run(), polling=True))
                    run.assert_called_once()
                    sleep.assert_not_called()

    def test_nonpolling_list_and_mutations_stay_strict(self):
        for operation in ("list", "publish", "delete", "pull"):
            for diagnostic in (SNAPSHOT_CHANGED, RUST_SNAPSHOT_CHANGED):
                with self.subTest(operation=operation, diagnostic=diagnostic):
                    run = Mock(return_value=result(1, stderr=diagnostic, operation=operation))
                    with patch("sync_scenarios.time.sleep") as sleep:
                        with self.assertRaisesRegex(AssertionError, diagnostic):
                            # Even wrapping a non-polling operation in readiness
                            # cannot turn it into a retryable read.
                            wait_for_cli_list("wanted path", 15, lambda: cli_output(run()))
                    run.assert_called_once()
                    sleep.assert_not_called()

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
