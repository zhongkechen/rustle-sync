# SPDX-License-Identifier: MPL-2.0

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from client_adapters import Adapter, AdapterHTTPError
    from rustle_adapter import RustleAdapter
    from disk_contract import data, decode, encode
    from fixtures import DaemonTestCase
    import run as runner
    from run import main
    from sync_scenarios import wait_for
    from profiles import select_cases


class FeatureRunnerTests(unittest.TestCase):
    def test_adapters_can_reject_internal_storage_access_before_sqlite(self):
        class OpaqueAdapter(Adapter):
            @property
            def state(self):
                raise NotImplementedError("opaque peer storage")

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = OpaqueAdapter("peer", root / "opaque", 0, 0)
            self.assertTrue(adapter.share.is_dir())
            with patch("disk_contract.sqlite3.connect") as connect:
                with self.assertRaisesRegex(NotImplementedError, "opaque peer storage"):
                    data(adapter, "SELECT 1")
                connect.assert_not_called()

    def test_http_adapters_expose_the_same_error_status(self):
        class EnvelopeAdapter(Adapter):
            def control(self, action, /, **fields):
                return {"http_error": 404}

        with TemporaryDirectory() as work:
            root = Path(work)
            external = EnvelopeAdapter("peer", root / "external", 0, 0)
            rustle = RustleAdapter("peer", root / "rustle", 0, 0)
            error = HTTPError("http://localhost/", 404, "private reason", {}, None)
            with patch("rustle_adapter.HTTP.open", side_effect=error):
                for node in (external, rustle):
                    with self.subTest(adapter=type(node).__name__), self.assertRaisesRegex(
                        AdapterHTTPError, r"^peer: GET missing: HTTP 404$"
                    ) as failure:
                        node.http("GET", "missing")
                    self.assertEqual(failure.exception.status, 404)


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
        for case in (
            "test_utp_only_transfers_both_directions",
            "test_dht_discovers_peer_after_shared_utp_port_fallback",
            "test_tls_same_origin_management_update_and_rest_session",
            "test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker",
            "test_background_bidirectional_updates_large_file_and_delete",
            "test_ignore_rules_protect_local_files_from_peer_updates_and_deletes",
        ):
            self.assertIn(case, baseline)
        self.assertIn("test_daemon_g_to_g_and_h_bidirectional_sync", baseline)
        self.assertLess(baseline, extended)
        self.assertEqual(extended, self.list_cases("--profile", "rustle"))
        self.assertEqual(extended, self.list_cases("--profile", "all"))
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
                        self.list_cases(*options, "--target-adapter", target, "--peer-adapter", peer),
                        expected,
                    )

    def test_external_adapters_keep_the_entire_case_catalog(self):
        for profile in ("v2", "v3", "all"):
            expected = self.list_cases("--profile", profile)
            for endpoints in (("--target-adapter", "third-party"),
                              ("--peer-adapter", "third-party"),
                              ("--target-adapter", "one", "--peer-adapter", "two")):
                self.assertEqual(self.list_cases("--profile", profile, *endpoints), expected)
        cases = self.list_cases("--profile", "v3", "--case", "advanced-*-denies",
                                "--peer-adapter", "third-party")
        self.assertEqual(cases, {"advanced-target-denies", "advanced-peer-denies"})

    def test_explicit_creator_selection_only_filters_by_name(self):
        args = ("--profile", "v3", "--peer-adapter", "third-party")
        cases = self.list_cases(*args)
        peer_only = self.list_cases(*args, "--case", "*-peer-creates")
        self.assertIn("ab-read-write-peer-creates", peer_only)
        self.assertIn("ab-read-write-target-creates", cases)
        self.assertEqual(peer_only, {case for case in cases if case.endswith("-peer-creates")})

    def test_obsolete_switches_are_rejected(self):
        for flag in ("--require-all", "--version", "--creators", "--fixture-module", "--target", "--peer"):
            with self.subTest(flag=flag), redirect_stderr(StringIO()) as output, \
                    self.assertRaises(SystemExit) as error:
                main([flag, "--list"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn(f"unrecognized arguments: {flag}", output.getvalue())

    def test_workflow_daemons_use_the_selected_endpoint_commands(self):
        target, peer = ["/fixture/target cli"], ["/fixture/peer cli"]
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
                    launches[node.role] = node.options["command"]
                    # Inspect routing before making any claims about daemon behavior.
                    if len(launches) == len(expected):
                        raise RuntimeError("captured daemon commands")

                output = StringIO()
                with patch.object(Adapter, "start", record_start), redirect_stderr(output), \
                        patch.object(DaemonTestCase, "start_hub", return_value=nullcontext("http://localhost")):
                    result = main(["--target-adapter", "rustle_adapter:RustleAdapter", "--target-command", target[0],
                                   "--peer-adapter", "rustle_adapter:RustleAdapter", "--peer-command", peer[0],
                                   "--case", name])
                self.assertEqual(result, 1)
                self.assertIn("captured daemon commands", output.getvalue())
                self.assertEqual(launches, {role: command
                                            for role, command in expected.items()})

    def test_interop_coverage_preserves_portable_matrix(self):
        standard = {f"{fmt}-{mode}-{role}-creates"
                    for fmt in ("ab", "def", "gh")
                    for mode in ("read-write", "read-only")
                    for role in ("target", "peer")}
        v2 = standard | {"ab-file-mtime-peer-creates", "ab-file-mtime-target-creates",
                         "ab-resume-peer-as-primary", "ab-resume-peer-as-backup",
                         "direct-tcp-known-peer"}
        advanced = {"advanced-peer-owns", "advanced-target-owns"}
        for profile, expected in (("v2", v2), ("v3", v2 | advanced)):
            with self.subTest(profile=profile):
                self.assertEqual(self.list_cases("--profile", profile, "--coverage", "interop"), expected)
                self.assertEqual(self.list_cases("--profile", profile, "--coverage", "interop",
                                                 "--peer-adapter", "nonexistent:Adapter"), expected)
                self.assertTrue(expected < self.list_cases("--profile", profile))
        self.assertEqual(self.list_cases("--profile", "v2", "--case", "ab-read-write-peer-creates"),
                         {"ab-read-write-peer-creates"})
        self.assertEqual(self.list_cases("--profile", "v3", "--coverage", "interop",
                                         "--feature", "advanced"), advanced)

    def test_explicit_denial_scope_is_not_silently_filtered(self):
        name = "advanced-target-denies"
        self.assertEqual(self.list_cases("--profile", "v3", "--case", name), {name})
        with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit):
            main(["--profile", "v3", "--coverage", "interop", "--case", name, "--list"])
        self.assertIn("no cases match", output.getvalue())

    def test_execution_requires_both_adapters(self):
        for args, missing in (([], "target"), (["--target-adapter", "rustle_adapter:RustleAdapter"], "peer")):
            with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit) as error:
                main(args)
            self.assertEqual(error.exception.code, 2)
            self.assertIn(f"--{missing}-adapter is required", output.getvalue())

    def test_removed_adapter_flags_are_not_accepted(self):
        for flag in ("--adapter-timeout", "--target-options", "--peer-options"):
            with self.subTest(flag=flag), redirect_stderr(StringIO()) as output, \
                    self.assertRaises(SystemExit) as error:
                main([flag, "value", "--list"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn("unrecognized arguments", output.getvalue())

    def test_explicit_empty_selection_fails(self):
        result = subprocess.run([sys.executable, str(DIR / "run.py"), "--profile", "v2",
                                 "--feature", "advanced", "--list"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no cases for feature", result.stderr)

    def test_verbose_traces_waits_and_cancels_watchdog_even_on_failure(self):
        def start(node, timeout):
            wait_for("sample readiness", 1, lambda: True)
            self.fail("intentional failure")

        args = ["--target-adapter", "rustle_adapter:RustleAdapter", "--peer-adapter", "rustle_adapter:RustleAdapter", "--case", "ab-file-mtime-peer-creates"]
        for flags in ([], ["--verbose"]):
            output = StringIO()
            with patch.object(Adapter, "start", start), redirect_stderr(output), \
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
        outcomes = {"ab-file-mtime-peer-creates": "passed",
                    "advanced-target-denies": "error", "ab-read-only-peer-creates": "skipped"}
        cases = {name.replace("-", "_"): result for name, result in outcomes.items()}

        def run_case(test):
            outcome = cases[test._testMethodName.removeprefix("test_")]
            if outcome == "error":
                raise RuntimeError("synthetic confidential diagnostic")
            if outcome == "skipped":
                raise unittest.SkipTest("synthetic confidential diagnostic")

        with TemporaryDirectory() as root, redirect_stderr(StringIO()), patch("run.faulthandler"):
            path = Path(root) / "report.json"
            for flags in ([], ["--verbose"]):
                args = ["--target-adapter", "rustle_adapter:RustleAdapter", "--peer-adapter", "rustle_adapter:RustleAdapter", "--report-json", str(path)]
                for name in outcomes:
                    args += ["--case", name]
                methods = {f"test_{name}": run_case for name in cases}
                with patch.multiple(runner.CatalogTests, **methods):
                    self.assertEqual(main(args + flags), 1)
                report = path.read_text()
                self.assertNotIn("confidential", report)
                self.assertEqual({row["name"]: row["result"] for row in json.loads(report)["cases"]},
                                 outcomes)

    def test_missing_adapter_is_reported_as_an_error_not_filtered(self):
        with TemporaryDirectory() as root, redirect_stderr(StringIO()) as output:
            path = Path(root) / "report.json"
            self.assertEqual(main(["--target-adapter", "rustle_adapter:RustleAdapter",
                                   "--target-command", str(Path(root) / "missing"),
                                   "--peer-adapter", "rustle_adapter:RustleAdapter",
                                   "--case", "advanced-target-denies",
                                   "--report-json", str(path)]), 1)
            self.assertIn("missing", output.getvalue())
            [case] = json.loads(path.read_text())["cases"]
            self.assertEqual((case["name"], case["result"]), ("advanced-target-denies", "error"))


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
