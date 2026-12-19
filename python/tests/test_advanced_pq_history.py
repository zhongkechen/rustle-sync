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

    def test_invitation_rejects_malformed_applicant_identifiers(self):
        unused = Invitation(Phase.UNUSED)
        pending = Invitation(Phase.PENDING, snapshot(1))
        for malformed in (b"", bytes(31), bytes(33), bytearray(snapshot(1)), "x" * 32):
            with self.subTest(applicant=malformed):
                with self.assertRaises(ValueError):
                    Invitation(Phase.PENDING, malformed)
                self.assertEqual(
                    request(unused, malformed, proves_secret=True, expired=False).value, "reject",
                )
                self.assertEqual(
                    owner_decision(pending, malformed, approve=True, expired=False).value, "reject",
                )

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


    def test_applicant_decision_policy_vectors(self):
        from rustle_sync.advanced_pq_invitation import classify_applicant_decision

        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-enrollment-decisions.json"
        for name, phase, approve, live, matches, ed, pq, expected in json.loads(
            vectors.read_text(encoding="utf-8")
        ):
            with self.subTest(case=name):
                state = Invitation(Phase(phase), snapshot(1) if phase != "unused" else None)
                result = classify_applicant_decision(
                    state, approve=approve, live_request=live, statement_matches=matches,
                    ed25519_verified=ed, ml_dsa_65_verified=pq,
                )
                self.assertEqual(result.value, expected)


class InvitationRecordTests(unittest.TestCase):
    def test_guarded_reservation_survives_contention_rollback_and_reopen(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import closing
        import sqlite3
        from tempfile import TemporaryDirectory
        from threading import Barrier

        from rustle_sync.advanced_pq_invitation import stage_verified_record
        from rustle_sync.codec import encode

        def record(state, protocol=b"advanced-pq"):
            return encode({b"protocol": protocol, b"version": 1, b"fixture": state})

        unused, pending_a, pending_b, denied = map(record, (b"unused", b"a", b"b", b"denied"))
        legacy = record(b"ordinary", b"advanced")
        schema = Path(__file__).resolve().parents[2] / "resources/sql/storage-v1.sql"
        with TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            with closing(sqlite3.connect(db)) as c, c:
                c.executescript(schema.read_text(encoding="utf-8"))
                c.execute("INSERT INTO folders VALUES ('one', '{}'), ('two', '{}')")
                c.execute("INSERT INTO advanced_shares VALUES ('one', ?), ('two', ?)", (unused, legacy))
            start = Barrier(2)

            def claim(next_value):
                with closing(sqlite3.connect(db)) as c:
                    start.wait(timeout=5)
                    with c:
                        c.execute("BEGIN IMMEDIATE")
                        return stage_verified_record(c, "one", expected=unused, replacement=next_value)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(claim, (pending_a, pending_b)))
            self.assertEqual(sum(results), 1)
            winner = pending_a if results[0] else pending_b

            def read(c, folder):
                return c.execute("SELECT data FROM advanced_shares WHERE folder=?", (folder,)).fetchone()[0]

            with closing(sqlite3.connect(db)) as c:
                self.assertEqual(read(c, "one"), winner)
                self.assertEqual(read(c, "two"), legacy)
                with self.assertRaises(ValueError):
                    stage_verified_record(c, "one", expected=winner, replacement=denied)
                c.execute("BEGIN IMMEDIATE")
                for rejected in (
                    record(b"legacy", b"advanced"), denied + b"e", winner,
                    denied.replace(b"6:denied", b"i9223372036854775808e"),
                    denied.replace(b"6:denied", b"l" * 33 + b"e" * 33),
                ):
                    with self.assertRaises(ValueError):
                        stage_verified_record(c, "one", expected=winner, replacement=rejected)
                self.assertFalse(stage_verified_record(c, "two", expected=unused, replacement=denied))
                with self.assertRaises(ValueError):
                    stage_verified_record(c, "two", expected=legacy, replacement=denied)
                self.assertTrue(stage_verified_record(c, "one", expected=winner, replacement=denied))
                c.rollback()
            with closing(sqlite3.connect(db)) as c:
                self.assertEqual(read(c, "one"), winner)
                with c:
                    c.execute("BEGIN IMMEDIATE")
                    self.assertTrue(stage_verified_record(c, "one", expected=winner, replacement=denied))
            with closing(sqlite3.connect(db)) as c:
                self.assertEqual(read(c, "one"), denied)
                self.assertEqual(read(c, "two"), legacy)
                c.execute("BEGIN IMMEDIATE")
                self.assertFalse(stage_verified_record(c, "one", expected=winner, replacement=unused))
