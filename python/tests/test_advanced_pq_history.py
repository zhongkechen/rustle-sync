# SPDX-License-Identifier: MPL-2.0

import json
import unittest
from pathlib import Path

from rustle_sync.advanced_pq_history import closed_grant_cutoff


def snapshot(number: int) -> bytes:
    return number.to_bytes(32, "big")


class ClosedGrantCutoffTests(unittest.TestCase):
    def test_shared_decision_vectors(self):
        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-cutoff.json"
        for case in json.loads(vectors.read_text(encoding="utf-8")):
            with self.subTest(case=case["name"]):
                parents = {snapshot(int(key)): [snapshot(p) for p in ids]
                           for key, ids in case["parents"].items()}
                outcome = closed_grant_cutoff(
                    snapshot(case["candidate"]), [snapshot(h) for h in case["heads"]],
                    parents, case["max_nodes"], case["max_edges"],
                )
                self.assertEqual(outcome.value, case["expected"])
