# SPDX-License-Identifier: MPL-2.0

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from client_adapters import RustleAdapter
    from disk_contract import decode, encode
    from fixtures import DaemonTestCase
    from run import main
    from sync_scenarios import wait_for


class FeatureRunnerTests(unittest.TestCase):
    def list_cases(self, *arguments):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--list", *arguments]), 0)
        return set(output.getvalue().splitlines())

    def test_feature_and_profile_filter_are_independent(self):
        sync = self.list_cases("--profile", "v2", "--feature", "sync", "--portable")
        self.assertEqual(len(sync), 8)
        archive = self.list_cases("--feature", "archive")
        self.assertIn("test_read_only_archive_persists_across_restart", archive)
        self.assertFalse(sync & archive)

    def test_standard_workflow_profiles_follow_the_share_protocol(self):
        baseline = self.list_cases("--profile", "v2")
        extended = self.list_cases("--profile", "v3")
        portable = self.list_cases("--profile", "v2", "--portable")
        for case in (
            "test_utp_only_transfers_both_directions",
            "test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker",
            "test_background_bidirectional_updates_large_file_and_delete",
            "test_ignore_rules_protect_local_files_from_peer_updates_and_deletes",
        ):
            self.assertIn(case, baseline)
            self.assertNotIn(case, portable)
        for case in (
            "test_daemon_g_to_g_and_h_bidirectional_sync",
            "test_dht_only_discovery_transfers_without_known_hosts",
        ):
            self.assertNotIn(case, baseline)
            self.assertIn(case, extended)

    def test_list_does_not_filter_by_implementation_name(self):
        for options in (
            ("--profile", "v2", "--feature", "sync", "--creators", "peer"),
            ("--profile", "all", "--case", "test_*"),
        ):
            expected = self.list_cases(*options)
            self.assertTrue(expected)
            for target, peer in (
                ("python3 -m rustle_sync", "/build/rustle-sync"),
                ("/build/rustle-sync", "python3 -m rustle_sync"),
                ("/another/target", "/another/peer"),
            ):
                with self.subTest(options=options, target=target, peer=peer):
                    self.assertEqual(
                        self.list_cases(*options, "--target", target, "--peer", peer),
                        expected,
                    )

    def test_creator_filter_does_not_drop_membership(self):
        cases = self.list_cases("--profile", "v3", "--portable", "--creators", "peer")
        self.assertEqual(len(cases), 9)
        self.assertIn("advanced-target-owns", cases)
        self.assertIn("advanced-peer-owns", cases)
        self.assertTrue(all(case.endswith("-peer-creates") for case in cases if not case.startswith("advanced")))

    def test_workflow_daemons_use_the_selected_endpoint_commands(self):
        target, peer = ["target-cli"], ["peer-cli"]
        cases = {
            "test_linked_device_disk_contract_and_restart": {"restart": target, "owner": peer},
            "test_ciphertext_replica_disk_contract_and_restart": {"restart": target, "owner": peer},
            "test_lan_discovery_syncs_without_known_hosts": {"lan-sender": peer, "lan-receiver": target},
            "test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker": {
                "tracker-sender": peer, "tracker-receiver": target,
            },
            "test_cli_list_pull_resume_publish_and_delete_against_running_daemon": {"cli-peer": peer},
            "test_rest_and_legacy_http_api_workflows": {"sender": target, "receiver": peer},
        }
        for name, expected in cases.items():
            with self.subTest(case=name):
                launches = {}

                def record_start(node, timeout):
                    launches[node.role] = node.command
                    # Stop at the launch boundary, before any client or API calls.
                    if len(launches) == len(expected):
                        raise RuntimeError("captured daemon commands")

                output = StringIO()
                with patch.object(RustleAdapter, "start", record_start), redirect_stderr(output), \
                        patch.object(DaemonTestCase, "start_hub", return_value=nullcontext("http://localhost")):
                    result = main(["--target", target[0], "--peer", peer[0], "--case", name])
                self.assertEqual(result, 1)
                self.assertIn("captured daemon commands", output.getvalue())
                self.assertEqual(launches, expected)

    def test_explicit_empty_selection_fails(self):
        result = subprocess.run([sys.executable, str(DIR / "run.py"), "--profile", "v2",
                                 "--feature", "archive", "--list"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no cases for feature", result.stderr)

    def test_external_fixture_can_register_private_assertions_without_starting_clients(self):
        class Extension(unittest.TestCase):
            def test_extension(self):
                self.fail("listing must not run cases")

        def environment():
            self.fail("listing must not start endpoints")

        fixture = SimpleNamespace(extra_cases=lambda _: [("metadata", Extension("test_extension"))],
                                  environment=environment)
        with patch.dict(sys.modules, {"fixture_for_tests": fixture}):
            args = ("--profile", "v3", "--fixture-module", "fixture_for_tests", "--creators", "peer")
            self.assertIn("test_extension", self.list_cases(*args))
            self.assertNotIn("test_extension", self.list_cases(*args, "--portable"))
            self.assertEqual(self.list_cases(*args, "--feature", "metadata"), {"test_extension", "ab-file-mtime-peer-creates"})

    def test_verbose_traces_waits_and_cancels_watchdog_even_on_failure(self):
        class Extension(unittest.TestCase):
            def test_wait(self):
                wait_for("sample readiness", 1, lambda: True)
                self.fail("intentional failure")

        fixture = SimpleNamespace(extra_cases=lambda _: [("metadata", Extension("test_wait"))])
        args = ["--fixture-module", "trace_fixture", "--case", "test_wait"]
        for flags in ([], ["--verbose"]):
            output = StringIO()
            with patch.dict(sys.modules, {"trace_fixture": fixture}), redirect_stderr(output), \
                    patch("run.faulthandler") as watchdog:
                self.assertEqual(main(args + flags), 1)
            log = output.getvalue()
            if flags:
                self.assertLess(log.index("START "), log.index("WAIT sample readiness"))
                self.assertLess(log.index("READY sample readiness"), log.index("END "))
                watchdog.dump_traceback_later.assert_called_once_with(90, repeat=True)
                watchdog.cancel_dump_traceback_later.assert_called_once_with()
            else:
                self.assertNotIn("[e2e ", log)
                watchdog.dump_traceback_later.assert_not_called()

    def test_report_records_pass_error_and_skip_without_copying_diagnostics(self):
        class Extension(unittest.TestCase):
            def test_ok(self):
                pass

            def test_error(self):
                raise RuntimeError("synthetic confidential diagnostic")

            def test_skipped(self):
                self.skipTest("synthetic confidential diagnostic")

        names = ("test_ok", "test_error", "test_skipped")
        fixture = SimpleNamespace(extra_cases=lambda _: [("metadata", Extension(name)) for name in names])
        with patch.dict(sys.modules, {"report_fixture": fixture}), TemporaryDirectory() as root, \
                redirect_stderr(StringIO()), patch("run.faulthandler"):
            path = Path(root) / "report.json"
            for flags in ([], ["--verbose"]):
                args = ["--fixture-module", "report_fixture", "--case", "test_*", "--report-json", str(path)]
                self.assertEqual(main(args + flags), 1)
                report = path.read_text()
                self.assertNotIn("confidential", report)
                self.assertEqual({row["name"]: row["result"] for row in json.loads(report)["cases"]},
                                 {"test_ok": "passed", "test_error": "error", "test_skipped": "skipped"})

    def test_report_marks_fixture_setup_failure_as_not_run(self):
        class Extension(unittest.TestCase):
            def test_unreached(self):
                self.fail("fixture setup should stop this case")

        @contextmanager
        def fail_setup():
            raise RuntimeError("fixture does not start")
            yield

        fixture = SimpleNamespace(extra_cases=lambda _: [("metadata", Extension("test_unreached"))],
                                  environment=fail_setup)
        with patch.dict(sys.modules, {"report_fixture": fixture}), TemporaryDirectory() as root:
            path = Path(root) / "report.json"
            with self.assertRaisesRegex(RuntimeError, "fixture does not start"):
                main(["--fixture-module", "report_fixture", "--case", "test_unreached", "--report-json", str(path)])
            self.assertEqual(json.loads(path.read_text())["cases"][0]["result"], "not-run")

    def test_missing_fixture_handler_is_an_error_not_a_skip(self):
        with patch.dict(sys.modules, {"fixture_without_sync": SimpleNamespace()}):
            with self.assertRaisesRegex(ValueError, "No sync adapter"):
                main(["--profile", "v2", "--fixture-module", "fixture_without_sync"])


class FormatOracleTests(unittest.TestCase):
    def test_canonical_binary_record(self):
        raw = b"d1:ali0ei-1e1:\xffe1:bi42ee"
        self.assertEqual(decode(raw), {b"a": [0, -1, b"\xff"], b"b": 42})
        self.assertEqual(encode(decode(raw)), raw)

    def test_rejects_noncanonical_or_incomplete_values(self):
        for raw in (b"i-0e", b"i01e", b"02:ab", b"3:ab", b"li1e", b"i0ei1e",
                    b"d1:bi1e1:ai2ee", b"d1:ai1e1:ai2ee", b"d1:ae"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode(raw)
