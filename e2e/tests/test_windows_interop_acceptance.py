# SPDX-License-Identifier: MPL-2.0
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from windows_interop_acceptance import template, validate


VERSIONS = {
    "rustle_version": "0.7.0", "reference_version": "3.1.3",
    "reference_build": "1080", "reference_edition": "Personal",
    "rustle_os_build": "Windows 11 24H2", "reference_os_build": "Windows 11 24H2",
    "rustle_fs": "NTFS", "reference_fs": "NTFS",
    "rustle_arch": "x64", "reference_arch": "x64",
}


class WindowsInteropAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.report = template()
        self.rows = self.report["cases"]

    def mark_pass(self, row):
        row.update(status="passed", endpoint_evidence="both-real", route="direct-tcp",
                   versions=copy.deepcopy(VERSIONS),
                   observations=list(row["required_observations"]))

    def test_template_covers_both_backends_three_placements_and_all_scenarios(self):
        counts, incomplete = validate(self.report)
        self.assertEqual(counts, {"not-run": 72})
        self.assertEqual(incomplete, 72)
        self.assertEqual(sum(r["required"] for r in self.rows), 30)
        self.assertEqual({r["backend"] for r in self.rows}, {"rust", "python"})

    def test_declared_pass_needs_actual_endpoints_route_versions_and_observations(self):
        row = self.rows[0]
        self.mark_pass(row)
        self.assertEqual(validate(self.report)[0]["passed"], 1)
        for key, val in (
            ("endpoint_evidence", "protocol-fixture"),
            ("route", None),
            ("versions", {}),
            ("observations", ["exact_files"]),
        ):
            with self.subTest(key=key):
                old = row[key]
                row[key] = val
                with self.assertRaises(ValueError):
                    validate(self.report)
                row[key] = old

    def test_required_cell_cannot_be_excluded(self):
        self.rows[0].update(status="unsupported", reason="not-in-tested-entitlement")
        with self.assertRaisesRegex(ValueError, "required scenario"):
            validate(self.report)

    def test_optional_unsupported_requires_actual_release_evidence(self):
        row = next(r for r in self.rows if not r["required"])
        row.update(status="unsupported", reason="not-in-tested-entitlement")
        with self.assertRaisesRegex(ValueError, "unsupported requires"):
            validate(self.report)
        row.update(endpoint_evidence="both-real", versions=copy.deepcopy(VERSIONS))
        self.assertEqual(validate(self.report)[0]["unsupported"], 1)

    def test_fixture_and_rustle_only_never_count_as_coverage(self):
        self.rows[0].update(status="fixture-only", reason="protocol-fixture",
                            endpoint_evidence="protocol-fixture")
        self.rows[1].update(status="rustle-only", reason="no-released-client",
                            endpoint_evidence="rustle-only")
        self.assertEqual(validate(self.report)[1], 72)

    def test_duplicate_missing_or_reordered_rows_are_rejected(self):
        self.rows[1] = copy.deepcopy(self.rows[0])
        with self.assertRaisesRegex(ValueError, "fixed matrix metadata"):
            validate(self.report)
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "matrix cardinality"):
            validate(self.report)

    def test_hidden_diagnostics_or_identifiers_are_rejected_without_echo(self):
        self.rows[0]["raw_log"] = "synthetic-secret-for-test"
        with self.assertRaisesRegex(ValueError, "row fields") as error:
            validate(self.report)
        self.assertNotIn(self.rows[0]["raw_log"], str(error.exception))

    def test_complete_only_when_all_rows_pass_or_optional_unsupported(self):
        for row in self.rows:
            self.mark_pass(row)
        self.assertEqual(validate(self.report)[1], 0)
        row = next(r for r in self.rows if not r["required"])
        row.update(status="blocked", reason="native-runtime-unavailable",
                   endpoint_evidence="none", route=None, versions={}, observations=[])
        self.assertEqual(validate(self.report)[1], 1)

    def test_windows_windows_scope_is_reported_separately_from_cross_os(self):
        for row in self.rows:
            if row["placement"] == "windows-windows":
                self.mark_pass(row)
        win_counts, win_incomplete = validate(self.report, placement_scope="windows-windows")
        self.assertEqual(win_counts, {"passed": 24})
        self.assertEqual(win_incomplete, 0)
        cross_counts, cross_incomplete = validate(self.report, placement_scope="cross-os")
        self.assertEqual(cross_counts, {"not-run": 48})
        self.assertEqual(cross_incomplete, 48)
        all_counts, all_incomplete = validate(self.report, placement_scope="all")
        self.assertEqual(all_counts, {"not-run": 48, "passed": 24})
        self.assertEqual(all_incomplete, 48)

    def test_invalid_placement_scope_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "placement scope"):
            validate(self.report, placement_scope="unknown")
