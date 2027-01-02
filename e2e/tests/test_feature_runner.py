# SPDX-License-Identifier: MPL-2.0

from contextlib import closing, nullcontext, redirect_stderr, redirect_stdout
from functools import wraps
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from client_adapters import AdapterHTTPError, PeerAdapter, PeerSpec, TargetAdapter
    from rustle_adapter import RustleAdapter
    from disk_contract import data, decode, encode, stopped_data
    from fixtures import DaemonTestCase
    import run as runner
    from run import main
    from sync_scenarios import wait_for
    from profiles import select_cases
    import test_manifest_pages
    import test_invitation_lifecycle
    import test_management


class FeatureRunnerTests(unittest.TestCase):
    def test_manifest_download_timeout_summary_is_target_only(self):
        with TemporaryDirectory() as tmp:
            share = Path(tmp)
            (share / "exact").write_bytes(b"same")
            (share / "different").write_bytes(b"wrong")
            paths = {"exact": b"same", "different": b"expected", "missing": b"later"}
            def http(method, route):
                self.assertEqual(method, "GET")
                if route == "folders/id/files":
                    return {"files": [{"path": "exact", "progress": 100},
                                      {"path": "different", "progress": 50},
                                      {"path": "missing", "progress": 0}]}
                self.assertEqual(route, "folders/id")
                return {"synclevel": 2}
            node = SimpleNamespace(share=share, http=http)
            self.assertEqual(test_manifest_pages.manifest_download_summary(node, "id", paths), {
                "exact": 1, "missing": 1, "different": 1, "unreadable": 0,
                "indexed": 3, "partial": 1, "reported_complete": 1, "synclevel": 2,
            })
            def unavailable(*args):
                raise TimeoutError("management timeout")
            node.http = unavailable
            summary = test_manifest_pages.manifest_download_summary(node, "id", paths)
            self.assertEqual(summary["target_api"], "TimeoutError")
            self.assertEqual(summary["exact"], 1)

    def test_standard_tls_fixture_child_failure_is_not_reported_as_success(self):
        # CI may run the implementation suite first in this interpreter.
        # Verify the fixture's isolation in a genuinely fresh runner process,
        # rather than deleting any modules or assuming the host is clean.
        subprocess.run([sys.executable, "-c", r"""
import sys
import unittest
sys.path.insert(0, sys.argv[1])
check = unittest.TestCase()
check.assertFalse("rustle_sync" in sys.modules, "fixture runner started contaminated")
from standard_tls_peer import exchange
check.assertTrue(exchange({"operation": "generate"})["read_key"].startswith("B"))
with check.assertRaisesRegex(AssertionError, r"Standard TLS peer failed \(exit [1-9]\d*\)"):
    exchange({"operation": "invalid fixture operation"})
check.assertFalse("rustle_sync" in sys.modules, "fixture runner imported implementation")
""", str(DIR)], check=True, timeout=65)

    def test_manifest_wire_fixture_failure_is_not_reported_as_success(self):
        subprocess.run([sys.executable, "-c", r"""
import sys
import unittest
sys.path.insert(0, sys.argv[1])
check = unittest.TestCase()
check.assertNotIn("rustle_sync", sys.modules)
from manifest_wire_peer import exchange
with check.assertRaisesRegex(AssertionError, "Wire fixture failed: KeyError"):
    exchange("invalid fixture operation")
check.assertNotIn("rustle_sync", sys.modules)
""", str(DIR)], check=True, timeout=10)

    def test_cli_runner_rejects_implementation_import(self):
        # An actual CI runner is a fresh interpreter. Inject the forbidden
        # module directly to verify that the command's exit status is nonzero.
        result = subprocess.run([sys.executable, "-c", r"""
import runpy
import sys
sys.path.insert(0, sys.argv[1])
sys.argv = [sys.argv[1] + "/run.py", "--list"]
sys.modules["rustle_sync"] = object()
runpy.run_path(sys.argv[0], run_name="__main__")
""", str(DIR)], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The black-box runner imported the implementation", result.stderr)

    def test_stopped_index_rolls_back_only_a_copy_of_interrupted_work(self):
        with TemporaryDirectory() as tmp:
            node = SimpleNamespace(state=Path(tmp))
            path = node.state / "rustle-sync.sqlite3"
            with closing(sqlite3.connect(path)) as db:
                db.executescript("""
                    PRAGMA journal_mode=DELETE;
                    PRAGMA user_version=1;
                    CREATE TABLE sample(value);
                    INSERT INTO sample VALUES (42);
                """)
            # Spill dirty pages, then exit without SQLite cleaning up.
            subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.executescript("PRAGMA cache_size=3; PRAGMA cache_spill=ON; BEGIN IMMEDIATE; UPDATE sample SET value=0;")
db.executemany("INSERT INTO sample VALUES (zeroblob(4096))", [()] * 64)
os._exit(0)
""", str(path)], check=True, timeout=10)
            before = {f.name: f.read_bytes() for f in node.state.iterdir()}
            self.assertIn(path.name + "-journal", before)
            with self.assertRaises(sqlite3.OperationalError):
                data(node, "SELECT value FROM sample")
            self.assertEqual(stopped_data(node, "SELECT value FROM sample"), [(42,)])
            self.assertEqual({f.name: f.read_bytes() for f in node.state.iterdir()}, before)

    def test_stopped_index_reads_committed_wal_only_from_copy(self):
        with TemporaryDirectory() as tmp:
            node = SimpleNamespace(state=Path(tmp))
            path = node.state / "rustle-sync.sqlite3"
            with closing(sqlite3.connect(path)) as db:
                db.executescript("PRAGMA user_version=1; CREATE TABLE sample(value);")
            # Commit a value into the WAL, then crash before its checkpoint.
            subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
db.executescript("PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0; INSERT INTO sample VALUES (42);")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE sample SET value=0")
os._exit(0)
""", str(path)], check=True, timeout=10)
            before = {f.name: f.read_bytes() for f in node.state.iterdir()}
            self.assertIn(path.name + "-wal", before)
            self.assertEqual(stopped_data(node, "SELECT value FROM sample"), [(42,)])
            self.assertEqual({f.name: f.read_bytes() for f in node.state.iterdir()}, before)

    def test_manifest_poll_does_not_fail_on_a_transient_database_lock(self):
        with TemporaryDirectory() as tmp:
            receiver = SimpleNamespace(state=Path(tmp))
            with closing(sqlite3.connect(receiver.state / "rustle-sync.sqlite3")) as writer:
                writer.executescript("""
                    PRAGMA user_version=1;
                    CREATE TABLE files (folder TEXT, path BLOB, entry BLOB);
                """)
                writer.execute("BEGIN EXCLUSIVE")
                writer.execute("INSERT INTO files VALUES (?, ?, ?)", ("fixture", b"path", b"entry"))
                self.assertFalse(test_manifest_pages.manifest_index_ready(receiver, "fixture", 1))
                writer.commit()
                self.assertTrue(test_manifest_pages.manifest_index_ready(receiver, "fixture", 1))

                writer.execute("PRAGMA user_version=2")
                with self.assertRaises(AssertionError):
                    test_manifest_pages.manifest_index_ready(receiver, "fixture", 1)

    def test_signed_history_poll_retries_a_busy_index_but_requires_exact_states(self):
        matches = test_manifest_pages.signed_history_matches
        with TemporaryDirectory() as tmp:
            node = SimpleNamespace(state=Path(tmp))
            with closing(sqlite3.connect(node.state / "rustle-sync.sqlite3")) as writer:
                writer.executescript("""
                    PRAGMA user_version=1;
                    CREATE TABLE files (folder TEXT, path BLOB, entry BLOB);
                """)
                writer.execute("BEGIN EXCLUSIVE")
                writer.execute("INSERT INTO files VALUES (?, ?, ?)",
                               ("share", b"gone", encode({b"main": {b"state": 2}})))
                self.assertFalse(matches(node, "share", {}))
                writer.commit()
                self.assertFalse(matches(node, "share", {"gone": 1}))
                self.assertTrue(matches(node, "share", {"gone": 2}))
                writer.execute("DROP TABLE files")
                with self.assertRaisesRegex(sqlite3.OperationalError, "no such table"):
                    matches(node, "share", {})

    def test_optimized_runner_never_executes_or_writes_a_report(self):
        env = os.environ.copy()
        env.pop("PYTHONOPTIMIZE", None)
        script = str(DIR / "run.py")
        with TemporaryDirectory() as directory:
            report = Path(directory) / "results.json"
            report.write_text("existing report")
            args = ["--profile", "v2", "--report-json", str(report)]
            for flags, overrides in ((["-O"], {}), ([], {"PYTHONOPTIMIZE": "1"})):
                with self.subTest(flags=flags, overrides=overrides):
                    run = subprocess.run([sys.executable, *flags, script, *args],
                                         env={**env, **overrides}, capture_output=True,
                                         text=True, timeout=20, check=False)
                    self.assertEqual(run.returncode, 2)
                    self.assertIn("E2E execution requires Python assertions", run.stderr)
                    self.assertEqual(report.read_text(), "existing report")
            normal = subprocess.run([sys.executable, script, *args], env=env,
                                    capture_output=True, text=True, timeout=20, check=False)
            self.assertIn("--target-adapter is required to run tests", normal.stderr)
        listed = subprocess.run([sys.executable, "-O", script, "--profile", "v2", "--list"],
                                env=env, capture_output=True, text=True, timeout=20, check=False)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("def-read-only-peer-creates", listed.stdout.splitlines())

    def test_discovery_reports_import_errors_before_walking_suite(self):
        with patch("run.unittest.TestLoader") as loader:
            loader.return_value.errors = ["Failed to import test module: broken_browser"]
            loader.return_value.discover.return_value = unittest.TestSuite([unittest.TestCase()])
            with self.assertRaisesRegex(RuntimeError, "Failed to import test module: broken_browser"):
                runner.select_workflows("all")

    def test_peer_spec_hides_target_interfaces_even_for_bundled_adapter(self):
        with TemporaryDirectory() as tmp:
            spec = PeerSpec(RustleAdapter, {})
            peer = spec.make("peer", Path(tmp) / "peer", 0, 0)
            self.assertTrue(peer.share.is_dir())
            for field in ("http", "http_port", "api_key", "http_password", "state", "cli_command",
                          "launch_command", "serve_args", "process"):
                with self.subTest(field=field):
                    self.assertFalse(hasattr(peer, field))
            self.assertFalse(hasattr(peer.spec, "cli"))
            with self.assertRaisesRegex(ValueError, "Not an assisting peer action"):
                peer.control("http", method="GET", path="client")
            with patch("disk_contract.sqlite3.connect") as connect:
                with self.assertRaisesRegex(AttributeError, "does not expose state"):
                    data(peer, "SELECT 1")
                connect.assert_not_called()

    def test_runner_requires_target_adapter_but_accepts_peer_only_adapter(self):
        arguments = ["--case", "management_contract"]
        peer_only = "client_adapters:PeerAdapter"
        rustle = "rustle_adapter:RustleAdapter"
        with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit) as error:
            main([*arguments, "--target-adapter", peer_only, "--peer-adapter", rustle])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("target: class must implement TargetAdapter", output.getvalue())
        # Stop at the runner boundary; this checks class validation, not daemon behavior.
        with patch("run.unittest.TextTestRunner") as runner:
            outcome = runner.return_value.run.return_value
            outcome.wasSuccessful.return_value = True
            outcome.skipped = []
            outcome.testsRun = 1
            self.assertEqual(main([*arguments, "--target-adapter", rustle, "--peer-adapter", peer_only]), 0)

    def test_http_adapters_expose_the_same_error_status(self):
        class EnvelopeAdapter(TargetAdapter):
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

    def test_ipv4_lan_multicast_and_existing_lan_cases_are_selected_independently(self):
        names = {"test_lan_discovery_syncs_without_known_hosts",
                 "test_ipv4_multicast_lan_discovery_syncs_without_known_hosts"}
        arguments = ("--profile", "v2", "--feature", "discovery")
        self.assertLessEqual(names, self.list_cases(*arguments))
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(self.list_cases(*arguments, "--case", name), {name})

    def test_management_profiles_follow_personal_capability_baselines(self):
        baseline = {
            "test_receive_directory_prompt_setting_is_shared_and_persistent",
            "test_folder_status_reports_sync_activity_and_preferences",
            "test_folder_known_hosts_can_be_replaced_atomically_and_persisted",
        }
        selective = "test_folder_status_preserves_download_when_selective_sync_enabled"
        for profile in ("v2", "v3", "rustle", "all"):
            with self.subTest(profile=profile):
                names = self.list_cases("--profile", profile, "--feature", "management")
                self.assertLessEqual(baseline, names)
                self.assertEqual(selective in names, profile != "v2")

    def test_standard_workflow_profiles_follow_the_share_protocol(self):
        baseline = self.list_cases("--profile", "v2")
        extended = self.list_cases("--profile", "v3")
        for case in (
            "test_utp_only_transfers_both_directions",
            "test_utp_recovers_through_loss_and_reordering",
            "test_tls_same_origin_management_update_and_rest_session",
            "test_daemon_discovers_and_syncs_via_sync_conf_and_tcp_tracker",
            "test_tracker_prefers_verified_direct_route_and_recovers_on_loss",
            "test_tracker_refresh_preserves_retry_and_serializes_unverified_routes",
            "test_relay_fallback_preserves_failed_direct_retry_history",
            "test_background_bidirectional_updates_large_file_and_delete",
            "test_ignore_rules_protect_local_files_from_peer_updates_and_deletes",
            "test_daemon_g_to_g_bidirectional_sync",
            "test_daemon_h_receives_without_publishing_local_edits",
            "test_unreadable_source_is_not_published_when_target_cannot_read_it",
        ):
            self.assertIn(case, baseline)
        self.assertLess(baseline, extended)
        rustle = self.list_cases("--profile", "rustle")
        self.assertLess(extended, rustle)
        self.assertEqual(rustle, self.list_cases("--profile", "all"))
        self.assertEqual(rustle, self.list_cases())
        self.assertIn("test_refuses_protected_volume_without_plaintext_fallback", rustle - extended)
        self.assertIn("test_owner_redelivers_signed_denial_on_new_substream", rustle - extended)
        for case in (
            "advanced-target-denies",
            "advanced-peer-denies",
            "test_advanced_peer_owner_denies_pending_enrollment",
            "test_owner_redelivers_denial_on_new_substream",
            "test_advanced_member_denial_survives_restart",
            "test_headless_chromium_advanced_share_member_denial",
            "test_legacy_unsigned_refusal_survives_offline_restart",
            "test_advanced_owner_denies_pending_enrollment",
            "test_browser_imports_and_reports_selective_sync",
            "test_tombstone_index_import_preserves_selective_state_after_restart",
            "test_http_api_dht_prefs_settings_and_zero_unsolicited_default",
            "link_join_contract",
            "test_advanced_reader_uses_second_known_host_after_restart",
            "test_advanced_member_pending_and_revoked_survive_restart",
            "test_headless_chromium_advanced_share_member_lifecycle",
            "test_headless_chromium_advanced_share_membership_lifecycle",
            "test_master_link_disconnected_target_does_not_create_local_directory",
            "test_receive_job_management_and_file_retention_after_restart",
        ):
            self.assertNotIn(case, baseline)
            self.assertIn(case, extended)

    def test_split_index_recovery_is_shared_v2_encrypted_replica_coverage(self):
        expected = {
            "test_restore_split_index_with_d_and_e",
            "test_split_index_requires_share_bound_public_key_for_e",
            "test_split_index_rejects_wrong_keys_and_corrupted_ciphertext",
            "test_split_index_rejects_nonempty_output_pending_wal_and_escaping_link",
        }
        for profile in ("v2", "v3", "all"):
            with self.subTest(profile=profile):
                self.assertEqual(self.list_cases("--profile", profile, "--feature", "encrypted-replicas",
                                                 "--case", "*split_index*"), expected)

    def test_tunnel_compression_requires_the_rustle_profile(self):
        compressed = "test_session_reports_and_resets_compressed_bytes"
        uncompressed = "test_session_reports_and_resets_uncompressed_transfer"
        for profile in ("v2", "v3", "rustle", "all"):
            with self.subTest(profile=profile):
                diagnostics = self.list_cases("--profile", profile, "--feature", "diagnostics")
                self.assertIn(uncompressed, diagnostics)
                if profile in ("rustle", "all"):
                    self.assertIn(compressed, diagnostics)
                else:
                    self.assertNotIn(compressed, diagnostics)

    def test_ordinary_rsls_remote_names_require_the_rustle_profile(self):
        managed = "test_cli_publish_never_transfers_managed_placeholders"
        extension = {"ordinary_suffix_placeholder_contract",
                     "test_cli_publish_preserves_ordinary_rsls_remote_name"}
        v2 = self.list_cases("--profile", "v2")
        v3 = self.list_cases("--profile", "v3")
        self.assertIn(managed, v2)
        self.assertNotIn("placeholder_contract", v2)
        self.assertIn("placeholder_contract", v3)
        self.assertFalse(extension & v3)
        for profile in ("rustle", "all"):
            self.assertLessEqual(extension, self.list_cases("--profile", profile))

    def test_dht_peer_discovery_requires_the_rustle_profile(self):
        cases = {
            "test_daemon_discovers_peer_via_dht_sync_conf",
            "test_dht_excludes_observed_and_hairpin_addresses_but_keeps_other_ports",
            "test_dht_rechecks_cached_candidates_after_tracker_observation",
            "test_dht_discovers_peer_on_shared_utp_socket",
            "test_dht_discovers_peer_after_shared_utp_port_fallback",
            "test_dht_announces_utp_port_with_explicit_udp_ports",
            "test_dht_only_discovery_transfers_without_known_hosts",
        }
        for profile in ("v2", "v3", "rustle", "all"):
            with self.subTest(profile=profile):
                if profile in ("v2", "v3"):
                    self.assertFalse(cases & self.list_cases("--profile", profile))
                else:
                    discovery = self.list_cases("--profile", profile, "--feature", "discovery")
                    self.assertLessEqual(cases, discovery)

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
        self.assertEqual(self.list_cases("--profile", "rustle", "--case", "advanced-*-denies",
                                         "--peer-adapter", "third-party"),
                         {"advanced-target-denies", "advanced-peer-denies"})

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
                with patch.object(TargetAdapter, "start", record_start), redirect_stderr(output), \
                        patch.object(DaemonTestCase, "start_hub", return_value=nullcontext("http://localhost")):
                    result = main(["--target-adapter", "rustle_adapter:RustleAdapter", "--target-command", target[0],
                                   "--peer-adapter", "rustle_adapter:RustleAdapter", "--peer-command", peer[0],
                                   "--case", name])
                self.assertEqual(result, 1)
                self.assertIn("captured daemon commands", output.getvalue())
                self.assertEqual(launches, {role: command
                                            for role, command in expected.items()})

    def test_full_profile_is_independent_of_adapter_and_includes_denial(self):
        for profile in ("v2", "v3", "all"):
            with self.subTest(profile=profile):
                expected = self.list_cases("--profile", profile)
                self.assertEqual(self.list_cases("--profile", profile, "--peer-adapter",
                                                 "nonexistent:Adapter"), expected)
        names = self.list_cases("--profile", "v3", "--feature", "advanced")
        self.assertTrue({"advanced-peer-owns", "advanced-target-owns", "advanced-target-denies"} <= names)
        self.assertIn("advanced-peer-denies", names)
        self.assertIn("advanced-peer-denies", self.list_cases("--profile", "all", "--feature", "advanced"))
        name = "advanced-target-denies"
        self.assertEqual(self.list_cases("--profile", "v3", "--case", name), {name})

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
            with patch.object(TargetAdapter, "start", start), redirect_stderr(output), \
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
                rows = json.loads(report)["cases"]
                self.assertEqual({row["name"]: row["result"] for row in rows}, outcomes)
                for row in rows:
                    self.assertGreaterEqual(row["duration_seconds"], 0)
                scope = {row["name"]: row.get("scope") for row in rows}
                self.assertEqual(scope["ab-read-only-peer-creates"],
                                 "Read-only target receives and does not publish local edits")

    def test_fixture_only_manifest_does_not_enter_the_selected_peer_context(self):
        from reporting import render_summary

        name = "test_large_signed_manifest_pages"
        original = getattr(test_manifest_pages.ManifestPageTests, name)

        @wraps(original)
        def verify_scope(case):
            self.assertIsNotNone(case.command)
            self.assertIsNone(case.peer_command)

        with TemporaryDirectory() as root, redirect_stderr(StringIO()):
            path = Path(root) / "report.json"
            with (patch.object(test_manifest_pages.ManifestPageTests, name, verify_scope),
                  patch.object(RustleAdapter, "suite_context", return_value=nullcontext()),
                  patch.object(PeerAdapter, "suite_context",
                               side_effect=AssertionError("Unused peer initialized")) as peer_context):
                self.assertEqual(main(["--target-adapter", "rustle_adapter:RustleAdapter",
                                       "--peer-adapter", "client_adapters:PeerAdapter",
                                       "--case", name, "--report-json", str(path)]), 0)
                peer_context.assert_not_called()
            report = json.loads(path.read_text())
            [row] = report["cases"]
            self.assertEqual(row["peer_fixture"], "signed-manifest page writer")
            self.assertEqual(row["result"], "passed")
            self.assertIn("Target against protocol fixture", render_summary(report))

    def test_signed_denial_fixture_scope_in_fixture_only_and_mixed_selections(self):
        from reporting import render_summary

        name = "test_owner_redelivers_signed_denial_on_new_substream"
        ordinary = "test_advanced_owner_denies_pending_enrollment"
        original = getattr(test_invitation_lifecycle.InvitationLifecycleTests, name)
        # Patch the test body, not the runner or decorators: exercise the
        # actual selection, context and report code without network I/O.
        @wraps(original)
        def fixture_scope(case):
            self.assertIsNotNone(case.command)
            self.assertIsNone(case.peer_command)

        @wraps(getattr(test_management.ManagementTests, ordinary))
        def ordinary_scope(case):
            self.assertIsNotNone(case.command)
            self.assertIsNotNone(case.peer_command)

        with TemporaryDirectory() as root, redirect_stderr(StringIO()):
            path = Path(root) / "report.json"
            args = ["--target-adapter", "rustle_adapter:RustleAdapter",
                    "--peer-adapter", "client_adapters:PeerAdapter",
                    "--profile", "rustle", "--case", name, "--report-json", str(path)]
            with (patch.object(test_invitation_lifecycle.InvitationLifecycleTests, name, fixture_scope),
                  patch.object(test_management.ManagementTests, ordinary, ordinary_scope),
                  patch.object(RustleAdapter, "suite_context", return_value=nullcontext()),
                  patch.object(PeerAdapter, "suite_context", return_value=nullcontext()) as peer_context):
                for mixed in (False, True):
                    with self.subTest(mixed=mixed):
                        peer_context.reset_mock()
                        self.assertEqual(main(args + (["--case", ordinary] if mixed else [])), 0)
                        if mixed:
                            peer_context.assert_called_once()
                        else:
                            peer_context.assert_not_called()
                        report = json.loads(path.read_text())
                        rows = {row["name"]: row for row in report["cases"]}
                        self.assertEqual(set(rows), {name, ordinary} if mixed else {name})
                        self.assertEqual(rows[name]["peer_fixture"], "signed denial verifier")
                        scope = "Target against protocol fixture: signed denial verifier"
                        self.assertEqual(rows[name]["scope"], scope)
                        self.assertEqual(rows[name]["result"], "passed")
                        self.assertIn(scope, render_summary(report))
                        if mixed:
                            self.assertNotIn("peer_fixture", rows[ordinary])
                            self.assertNotIn("scope", rows[ordinary])
                            self.assertEqual(rows[ordinary]["result"], "passed")

    def test_regular_large_manifest_still_requires_selected_peer(self):
        with redirect_stderr(StringIO()) as output, self.assertRaises(SystemExit) as error:
            main(["--target-adapter", "rustle_adapter:RustleAdapter",
                  "--case", "test_large_standard_share_index_from_peer"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--peer-adapter is required", output.getvalue())

    def test_report_summary_keeps_unrun_rows_and_escapes_table_cells(self):
        from reporting import render_summary

        report = {"profile": "all", "cases": [
            {"name": "first", "feature": "sync", "result": "passed", "duration_seconds": 0.125},
            {"name": "second|<tag>\nline", "feature": "sync", "result": "not-run"},
        ]}
        summary = render_summary(report)
        self.assertIn("2 selected", summary)
        self.assertIn("| first | sync | 0.125 s | passed |", summary)
        self.assertIn("| second&#124;&lt;tag&gt; line | sync | — | not-run |", summary)
        self.assertIn("No case report was produced", render_summary(None))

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
