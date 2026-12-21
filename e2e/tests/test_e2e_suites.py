# SPDX-License-Identifier: MPL-2.0

from contextlib import contextmanager
import importlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    suites = importlib.import_module("suites")
    profiles = importlib.import_module("profiles")
    from test_recovery import RecoverySources


class E2EProfileTests(unittest.TestCase):
    def setUp(self):
        self.target = SimpleNamespace(role="target")
        self.peer = SimpleNamespace(role="peer")
        self.pair = suites.SyncPair(self.target, self.peer)

    def run_suite(self, suite):
        result = unittest.TestResult()
        suite.run(result)
        self.assertTrue(result.wasSuccessful(), result.errors)
        return result.testsRun

    def test_catalog_is_unique_and_profiles_are_cumulative(self):
        baseline, extended, full = [
            {case.name for case in profiles.select_cases(name)}
            for name in ("v2", "v3", "rustle")
        ]
        self.assertEqual((len(baseline), len(extended), len(full)), (22, 29, 29))
        self.assertEqual(len(profiles.CATALOG), len(full))
        self.assertLess(baseline, extended)
        self.assertEqual(extended, full)
        self.assertEqual(profiles.select_cases("rustle"), profiles.select_cases("all"))
        self.assertEqual({case.tier for case in profiles.select_cases("v2")}, {"v2"})
        self.assertEqual({case.tier for case in profiles.select_cases("v3")}, {"v2", "v3"})

    def test_default_catalog_covers_both_creators_and_owners(self):
        cases = profiles.select_cases("all")
        self.assertEqual(len(cases), 29)
        self.assertEqual({case.role for case in cases if case.kind == "sync"}, {"target", "peer"})
        self.assertEqual({case.role for case in cases if case.kind == "membership"}, {"target", "peer"})
        with self.assertRaisesRegex(ValueError, "No membership adapter"):
            suites.build_suite(cases, open_sync=lambda case: None, recovery_sources=lambda case: None)

    def test_sync_dispatch_preserves_roles_and_restart_hook(self):
        cases = [case for case in profiles.select_cases("v2")
                 if case.kind == "sync" and case.share_format == "ab" and case.behavior is None
                 and case.role == "peer"]
        self.pair.while_offline = lambda endpoint, write: None
        self.pair.rescan_reader = lambda: None

        @contextmanager
        def open_pair(case):
            yield self.pair

        with patch.object(suites, "run_read_write") as rw, patch.object(suites, "run_read_only") as ro:
            self.assertEqual(self.run_suite(suites.build_suite(cases, open_sync=open_pair)), 2)
        rw.assert_called_once_with(self.target, self.peer, creator="peer",
                                   while_offline=self.pair.while_offline, timeout=45, report_initial=None)
        ro.assert_called_once_with(self.target, self.peer, reader="target", timeout=45, quiet_time=8,
                                   rescan_reader=self.pair.rescan_reader, report_initial=None)

    def test_membership_dispatch_swaps_ownership_not_roles(self):
        cases = [case for case in profiles.select_cases("all") if case.kind == "membership"]

        @contextmanager
        def open_pair(case):
            yield self.pair

        with patch.object(suites, "run_advanced") as run, patch.object(suites, "run_advanced_denial") as deny:
            self.assertEqual(self.run_suite(suites.build_suite(cases, open_membership=open_pair)), 4)
        for calls in (run.call_args_list, deny.call_args_list):
            self.assertEqual([call.args for call in calls],
                             [(self.target, self.peer), (self.peer, self.target)])
        self.assertEqual((self.target.role, self.peer.role), ("target", "peer"))

    def test_metadata_dispatch_swaps_sender_and_receiver(self):
        cases = [case for case in profiles.select_cases("v2") if case.behavior == "file-mtime"]

        @contextmanager
        def open_pair(case):
            yield self.pair

        with patch.object(suites, "run_file_mtime") as run:
            self.assertEqual(self.run_suite(suites.build_suite(cases, open_sync=open_pair)), 2)
        self.assertEqual([call.args for call in run.call_args_list],
                         [(self.target, self.peer), (self.peer, self.target)])

    def test_recovery_uses_public_scenario_for_both_peer_positions(self):
        cases = [case for case in profiles.select_cases("v2") if case.kind == "recovery"]
        configs = {role: RecoverySources(("target",), ("peer",), peer_primary=role == "primary")
                   for role in ("primary", "backup")}
        with patch("test_recovery.run_recovery") as run:
            self.assertEqual(self.run_suite(suites.build_suite(
                cases, recovery_sources=lambda case: configs[case.role])), 2)
        self.assertEqual([call.args for call in run.call_args_list],
                         [(configs["primary"],), (configs["backup"],)])
