# SPDX-License-Identifier: MPL-2.0
import json
import unittest
from pathlib import Path
from rustle_sync.snapshot_history import Header, History, Outcome, origin, reconcile_install_path

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "rust/src/snapshot_history_vectors.json").read_text())
SHARE = bytes(range(32))


class SnapshotHistoryTests(unittest.TestCase):
    def test_v5_header_rejects_other_domains(self):
        encoded = Header(SHARE, bytes(32), (origin(SHARE),)).to_bytes()
        # Mutate only the domain, leaving the otherwise valid v5 shape unchanged.
        with self.assertRaisesRegex(ValueError, "invalid snapshot header"):
            Header.parse(encoded.replace(b"/v5/", b"/pq/", 1))

    def test_shared_vectors(self):
        ids = {"G": origin(SHARE)}
        self.assertEqual(ids["G"].hex(), VECTORS["origin"])
        graph = History(SHARE)
        for name, root, parents, expected in VECTORS["headers"]:
            header = Header(SHARE, bytes([root]) * 32, tuple(ids[p] for p in parents))
            self.assertEqual(Header.parse(header.to_bytes()), header)
            ids[name] = graph.add_verified_header(header)
            self.assertEqual(ids[name].hex(), expected)
        for old, incoming, new, outcome, installable in VECTORS["decisions"]:
            with self.subTest(old=old, incoming=incoming):
                result = graph.decide(tuple(ids[h] for h in old), ids[incoming])
                self.assertEqual(result.outcome.value, outcome)
                self.assertEqual(result.heads, tuple(ids[h] for h in new))
                self.assertEqual(result.installable, ids.get(installable))

        self.assertEqual(graph.reconcile_trusted_heads((ids["C"],), (ids["D"],)), (ids["D"], ids["C"]))
        self.assertEqual(graph.reconcile_trusted_heads((ids["M"],), (ids["D"],)), (ids["M"],))
        self.assertIsNone(graph.reconcile_trusted_heads((ids["M"],), (b"?" * 32,)))
        self.assertIsNone(graph.reconcile_trusted_heads((ids["M"],), (ids["D"],), budget=1))

        self.assertIsNone(graph.reconcile_trusted_heads((ids["B"], ids["C"]), (ids["M"],)))
        self.assertIsNone(graph.reconcile_trusted_heads((ids["M"],), (ids["B"], ids["C"])))

        exhausted = graph.decide((ids["D"], ids["C"]), ids["C"], budget=0)
        self.assertEqual(exhausted.outcome, Outcome.DEFER)
        self.assertIsNone(exhausted.installable)

        ids["?"] = b"?" * 32
        def lookup(names):
            return tuple(ids[h] for h in names)

        for row in VECTORS["external_checkpoint_updates"]:
            title, previous, proposed, local, external, budget, expected = row
            with self.subTest(title=title):
                result = graph.plan_external_checkpoint_update(
                    lookup(previous), lookup(proposed), lookup(local),
                    None if external is None else lookup(external), budget=budget,
                )
                self.assertEqual(result.value, expected)

        for pending, previous, current, budget, expected in VECTORS["install_plans"]:
            with self.subTest(pending=pending, previous=previous, current=current, budget=budget):
                result = graph.plan_interrupted_install(
                    ids[pending], tuple(ids[h] for h in previous),
                    tuple(ids[h] for h in current), budget=budget,
                )
                self.assertEqual(result.value, expected)

    def test_interrupted_path_evidence_vectors(self):
        for title, phase, before, after, expected in VECTORS["install_paths"]:
            with self.subTest(title=title):
                self.assertEqual(
                    reconcile_install_path(phase=phase, proves_before=before, proves_after=after).value,
                    expected,
                )

    def test_missing_unknown_or_budget_limited_is_deferred(self):
        graph = History(SHARE, max_headers=1)
        start = origin(SHARE)
        first = Header(SHARE, b"1" * 32, (start,))
        next_header = Header(SHARE, b"2" * 32, (first.snapshot_id(),))
        self.assertIsNone(graph.add_verified_header(next_header))
        self.assertEqual(graph.add_verified_header(first), first.snapshot_id())
        self.assertIsNone(graph.add_verified_header(next_header))
        self.assertEqual(graph.decide((start,), next_header.snapshot_id()).outcome, Outcome.DEFER)
        self.assertEqual(graph.decide((start,), first.snapshot_id(), budget=0).outcome, Outcome.DEFER)
        self.assertEqual(graph.decide((b"f" * 32,), first.snapshot_id()).outcome, Outcome.DEFER)
        with self.assertRaises(ValueError):
            graph.add_verified_header(Header(b"x" * 32, b"1" * 32, (origin(b"x" * 32),)))

    def test_noncanonical_headers(self):
        first = Header(SHARE, b"a" * 32, (origin(SHARE),)).to_bytes()
        for invalid in (b"\x00" + first, first + b"\x00", first[:-1]):
            with self.assertRaises(ValueError):
                Header.parse(invalid)
        for parents in ((), (b"b" * 32, b"a" * 32), (b"a" * 32,) * 2,
                        tuple(sorted((origin(SHARE), b"z" * 32))),
                        tuple(bytes([n]) * 32 for n in range(65))):
            with self.assertRaises(ValueError):
                Header(SHARE, b"c" * 32, parents)


if __name__ == "__main__":
    unittest.main()
