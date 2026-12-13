# SPDX-License-Identifier: MPL-2.0

import json
import unittest
from pathlib import Path

from rustle_sync.advanced_pq_history import classify_acl_revision, closed_grant_cutoff
from rustle_sync.advanced_pq_invitation import Invitation, Phase, owner_decision, request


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


    def test_acl_revision_vectors(self):
        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-acl.json"
        for name, epoch, digest, previous, tip, prefix, fork_pending, expected in json.loads(
            vectors.read_text(encoding="utf-8")
        ):
            with self.subTest(case=name):
                verdict = classify_acl_revision(
                    epoch, snapshot(digest), snapshot(previous) if previous is not None else None,
                    (tip[0], snapshot(tip[1])) if tip is not None else None,
                    {int(k): snapshot(v) for k, v in prefix.items()},
                    fork_pending,
                )
                self.assertEqual(verdict.value, expected)

    def test_invitation_vectors(self):
        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-invitation.json"
        for name, action, phase, saved, actor, flag, expired, expected in json.loads(
            vectors.read_text(encoding="utf-8")
        ):
            with self.subTest(case=name):
                state = Invitation(Phase(phase), snapshot(saved) if saved is not None else None)
                applicant = snapshot(actor) if actor is not None else None
                if action == "request":
                    verdict = request(state, applicant, proves_secret=flag, expired=expired)
                else:
                    self.assertEqual(action, "owner")
                    verdict = owner_decision(state, applicant, approve=flag, expired=expired)
                self.assertEqual(verdict.value, expected)
