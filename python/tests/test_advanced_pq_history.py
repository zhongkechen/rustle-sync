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


class SignaturePrimitiveTests(unittest.TestCase):
    def test_shared_signature_primitive_vectors(self):
        """Provider capability only; not an application-message verifier."""
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        except ImportError:
            MLDSA65PublicKey = None

        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-signature-primitives.json"
        fixture = json.loads(vectors.read_text(encoding="utf-8"))

        def raw(field, name):
            return bytes.fromhex(fixture[field][name])

        def verify(key_type, public_key, signature, message, sizes):
            if (len(public_key), len(signature)) != sizes:
                return False
            if key_type is None:
                return None   # provider unavailable, never accepted
            try:
                key_type.from_public_bytes(public_key).verify(signature, message)
            except (InvalidSignature, ValueError):
                return False
            except UnsupportedAlgorithm:
                return None
            return True

        # Probe capability explicitly using the positive vector; unavailable
        # providers must not report any well-shaped ML-DSA signature as valid.
        available = verify(
            MLDSA65PublicKey, raw("ml_dsa_65_keys", "pinned"),
            raw("ml_dsa_65_signatures", "original"), raw("statements", "original"),
            (1952, 3309),
        )
        self.assertIsNot(available, False, "provider rejected the known-valid ML-DSA-65 signature")
        print("ML-DSA-65 primitive:", "available" if available is True else "unavailable")
        for name, message, ed_key, ed_sig, pq_key, pq_sig, expected_ed, expected_pq in fixture["cases"]:
            with self.subTest(case=name):
                statement = raw("statements", message)
                ed = verify(
                    Ed25519PublicKey, raw("ed25519_keys", ed_key),
                    raw("ed25519_signatures", ed_sig), statement, (32, 64),
                )
                pq_public = raw("ml_dsa_65_keys", pq_key)
                pq_signature = raw("ml_dsa_65_signatures", pq_sig)
                pq = verify(MLDSA65PublicKey, pq_public, pq_signature, statement, (1952, 3309))
                self.assertIs(ed, expected_ed)
                if available is True or (len(pq_public), len(pq_signature)) != (1952, 3309):
                    self.assertIs(pq, expected_pq)
                else:
                    self.assertIsNone(pq)
                self.assertEqual(ed is True and pq is True, available is True and expected_ed and expected_pq)


class WriteGrantContinuityTests(unittest.TestCase):
    def test_shared_vectors(self):
        from rustle_sync.advanced_pq_history import classify_write_grant

        path = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-grant-continuity.json"
        parents = {snapshot(1): [], snapshot(2): [snapshot(1)], snapshot(3): [snapshot(1)],
                   snapshot(4): [snapshot(2)]}
        for name, candidate, cited, tip, revisions, limit, expected in json.loads(path.read_text()):
            with self.subTest(case=name):
                result = classify_write_grant(
                    snapshot(candidate), (cited[0], snapshot(cited[1])), (tip[0], snapshot(tip[1])),
                    [(epoch, snapshot(digest), snapshot(prev) if prev is not None else None,
                      active, [snapshot(head) for head in heads] if heads is not None else None)
                     for epoch, digest, prev, active, heads in revisions],
                    parents, limit, 8, 16,
                )
                self.assertEqual(result.value, expected)


class ClosedHeadReviewTests(unittest.TestCase):
    def test_shared_vectors(self):
        from rustle_sync.advanced_pq_history import review_closed_grant_heads

        path = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-closed-heads.json"
        for name, local, heads, parents, max_nodes, max_edges, expected in json.loads(path.read_text()):
            with self.subTest(case=name):
                graph = {snapshot(int(node)): [snapshot(p) for p in links]
                         for node, links in parents.items()}
                result = review_closed_grant_heads(
                    [snapshot(h) for h in local], [snapshot(h) for h in heads],
                    graph, max_nodes, max_edges,
                )
                self.assertEqual(result.value, expected)


class EnrollmentBindingTests(unittest.TestCase):
    def test_shared_draft_binding_vectors(self):
        from hashlib import sha256
        from rustle_sync.advanced_pq_invitation import enrollment_decision_statement

        vectors = Path(__file__).resolve().parents[2] / "resources/vectors/adr0005-enrollment-binding-draft.json"
        statements = set()
        for name, approve, suite, share, invite, ed, pq, file_ed, file_pq, length, digest in json.loads(vectors.read_text()):
            with self.subTest(name=name):
                args = dict(approve=approve, suite=suite.encode(), share_id=bytes([share]) * 32,
                            invitation_id=bytes([invite]) * 32, access_ed25519=bytes([ed]) * 32,
                            access_ml_dsa_65=bytes([pq]) * 1952,
                            file_ed25519=None if file_ed is None else bytes([file_ed]) * 32,
                            file_ml_dsa_65=None if file_pq is None else bytes([file_pq]) * 1952)
                statement = enrollment_decision_statement(**args)
                self.assertEqual((len(statement), sha256(statement).hexdigest()), (length, digest))
                self.assertNotIn(statement, statements)
                statements.add(statement)
                for bad in (dict(suite=b""), dict(share_id=bytes(31)), dict(invitation_id=bytes(65)),
                            dict(access_ed25519=bytes(33)), dict(access_ml_dsa_65=bytes(1951)),
                            dict(file_ed25519=bytes(32), file_ml_dsa_65=None)):
                    with self.assertRaises(ValueError):
                        enrollment_decision_statement(**(args | bad))
