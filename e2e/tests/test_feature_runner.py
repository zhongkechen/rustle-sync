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
    from profiles import select_cases


class FeatureRunnerTests(unittest.TestCase):
    def list_cases(self, *arguments):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--list", *arguments]), 0)
        return set(output.getvalue().splitlines())

    def test_feature_and_profile_filter_are_independent(self):
        sync = {c.name for c in select_cases("v2") if c.feature == "sync"}
        self.assertEqual(len(sync), 13)
        archive = self.list_cases("--feature", "archive")
        self.assertIn("test_read_only_archive_persists_across_restart", archive)
        self.assertFalse(sync & archive)

    def test_standard_workflow_profiles_follow_the_share_protocol(self):
        baseline = self.list_cases("--profile", "v2")
        extended = self.list_cases("--profile", "v3")
        fixture = SimpleNamespace()
        with patch.dict(sys.modules, {"catalog_fixture": fixture}):
            external = self.list_cases("--profile", "v2", "--fixture-module", "catalog_fixture")
        for case in (
            "test_utp_only_transfers_both_directions",
            "test_dht_discovers_peer_after_shared_utp_port_fallback",
            "test_tls_same_origin_management_update_and_rest_session",
            "test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker",
            "test_background_bidirectional_updates_large_file_and_delete",
            "test_ignore_rules_protect_local_files_from_peer_updates_and_deletes",
        ):
            self.assertIn(case, baseline)
            self.assertNotIn(case, external)
        self.assertIn("test_daemon_g_to_g_and_h_bidirectional_sync", baseline)
        self.assertLess(baseline, extended)
        rustle = self.list_cases("--profile", "rustle")
        self.assertLess(extended, rustle)
        self.assertEqual(rustle, self.list_cases("--profile", "all"))
        self.assertEqual(rustle, self.list_cases())
        self.assertIn("test_refuses_protected_volume_without_plaintext_fallback", rustle - extended)
        for case in (
            "test_browser_imports_and_reports_selective_sync",
            "test_tombstone_index_import_preserves_selective_state_after_restart",
            "test_dht_only_discovery_transfers_without_known_hosts",
        ):
            self.assertNotIn(case, baseline)
            self.assertIn(case, extended)

    def test_list_does_not_filter_by_implementation_name(self):
        for options in (
            ("--profile", "v2", "--feature", "sync", "--case", "*-peer-creates"),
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

    def test_default_fixture_coverage_and_explicit_single_creator_filter(self):
        with patch.dict(sys.modules, {"catalog_fixture": SimpleNamespace()}):
            args = ("--profile", "v3", "--fixture-module", "catalog_fixture")
            cases = self.list_cases(*args)
            peer_only = self.list_cases(*args, "--case", "*-peer-creates")
        self.assertIn("advanced-target-owns", cases)
        self.assertIn("advanced-peer-owns", cases)
        self.assertIn("ab-resume-peer-as-primary", cases)
        self.assertIn("ab-resume-peer-as-backup", cases)
        self.assertIn("ab-file-mtime-peer-creates", cases)
        self.assertIn("ab-file-mtime-target-creates", cases)
        self.assertIn("ab-read-write-peer-creates", cases)
        self.assertIn("ab-read-write-target-creates", cases)
        self.assertEqual(peer_only, {case for case in cases if case.endswith("-peer-creates")})

    def test_explicit_advanced_denial_capability(self):
        denied = {"advanced-target-denies", "advanced-peer-denies"}
        owns = {"advanced-target-owns", "advanced-peer-owns"}
        self.assertTrue(denied <= self.list_cases("--profile", "v3", "--feature", "advanced"))
        self.assertEqual(self.list_cases("--profile", "v3", "--feature", "advanced",
                                         "--peer-adapter", "third-party"), owns)
        with patch.dict(sys.modules, {"catalog_fixture": SimpleNamespace()}):
            args = ("--profile", "v3", "--fixture-module", "catalog_fixture")
            self.assertEqual(self.list_cases(*args, "--feature", "advanced"), owns)
            with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit) as error:
                main([*args, "--case", "*-denies", "--list"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn("no cases match", output.getvalue())
        with patch.dict(sys.modules, {"catalog_fixture": SimpleNamespace(SUPPORTS_ADVANCED_DENIAL=True)}):
            self.assertEqual(self.list_cases(*args, "--feature", "advanced"), owns | denied)

    def test_obsolete_switches_are_rejected(self):
        for flag in ("--require-all", "--version", "--creators"):
            with self.subTest(flag=flag), redirect_stderr(StringIO()) as output, \
                    self.assertRaises(SystemExit) as error:
                main([flag, "--list"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn(f"unrecognized arguments: {flag}", output.getvalue())

    def test_workflow_daemons_use_the_selected_endpoint_commands(self):
        target, peer = ["target-cli"], ["peer-cli"]
        cases = {
            "test_linked_device_disk_contract_and_restart": {"restart": target, "owner": peer},
            "test_ciphertext_replica_disk_contract_and_restart": {"restart": target, "owner": peer},
            "lan_discovery_contract": {"target": target, "peer": peer},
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
                                 "--feature", "advanced", "--list"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no cases for feature", result.stderr)

    def test_external_fixture_uses_the_public_cases_and_has_no_extension_entrypoint(self):
        def unused(*args):
            self.fail("listing must not call fixture hooks")

        fixture = SimpleNamespace(extra_cases=unused, environment=unused)
        with patch.dict(sys.modules, {"fixture_for_tests": fixture}):
            args = ("--profile", "v2", "--fixture-module", "fixture_for_tests")
            self.assertEqual(self.list_cases(*args, "--feature", "metadata"),
                             {"ab-file-mtime-peer-creates", "ab-file-mtime-target-creates"})
            self.assertEqual(self.list_cases(*args, "--feature", "recovery"),
                             {"ab-resume-peer-as-primary", "ab-resume-peer-as-backup"})
        with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit) as error:
            main(["--portable", "--list"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("unrecognized arguments: --portable", output.getvalue())

    def test_verbose_traces_waits_and_cancels_watchdog_even_on_failure(self):
        @contextmanager
        def open_pair(case):
            wait_for("sample readiness", 1, lambda: True)
            self.fail("intentional failure")
            yield

        fixture = SimpleNamespace(open_sync=open_pair)
        args = ["--fixture-module", "trace_fixture", "--case", "ab-file-mtime-peer-creates"]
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
        names = ("ab-file-mtime-peer-creates", "ab-file-mtime-target-creates", "ab-read-only-peer-creates")

        @contextmanager
        def open_pair(case):
            if case.name == names[1]:
                raise RuntimeError("synthetic confidential diagnostic")
            if case.name == names[2]:
                raise unittest.SkipTest("synthetic confidential diagnostic")
            yield SimpleNamespace(endpoints=lambda: (object(), object()), report_initial=None)

        fixture = SimpleNamespace(open_sync=open_pair)
        with patch.dict(sys.modules, {"report_fixture": fixture}), TemporaryDirectory() as root, \
                redirect_stderr(StringIO()), patch("run.faulthandler"), patch("suites.run_file_mtime"):
            path = Path(root) / "report.json"
            for flags in ([], ["--verbose"]):
                args = ["--fixture-module", "report_fixture", "--report-json", str(path)]
                for name in names:
                    args += ["--case", name]
                self.assertEqual(main(args + flags), 1)
                report = path.read_text()
                self.assertNotIn("confidential", report)
                self.assertEqual({row["name"]: row["result"] for row in json.loads(report)["cases"]},
                                 dict(zip(names, ("passed", "error", "skipped"))))

    def test_report_marks_fixture_setup_failure_as_not_run(self):
        @contextmanager
        def fail_setup():
            raise RuntimeError("fixture does not start")
            yield

        fixture = SimpleNamespace(open_sync=lambda case: self.fail("fixture setup should stop this case"),
                                  environment=fail_setup)
        with patch.dict(sys.modules, {"report_fixture": fixture}), TemporaryDirectory() as root:
            path = Path(root) / "report.json"
            with self.assertRaisesRegex(RuntimeError, "fixture does not start"):
                main(["--fixture-module", "report_fixture", "--case", "ab-file-mtime-peer-creates",
                      "--report-json", str(path)])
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
