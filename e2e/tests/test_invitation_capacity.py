# SPDX-License-Identifier: MPL-2.0

"""Regression checks for the single-use scenario's admission evidence."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

DIR = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(DIR), *sys.path]):
    from test_invitation_lifecycle import (
        invitation_exhaustion_observed, require_unapproved_invitation,
    )


class InvitationCapacityEvidenceTests(unittest.TestCase):
    def test_disconnected_or_stale_diagnostic_is_not_exhausted_request_evidence(self):
        with TemporaryDirectory() as root:
            log = Path(root) / "owner.log"
            log.write_bytes(b"DEBUG: Closed incoming peer connection: Advanced invitation exhausted\n")
            offset = log.stat().st_size
            with log.open("ab") as stream:
                stream.write(b"Peer session ended: invitation expired\n")
            self.assertFalse(invitation_exhaustion_observed(log, offset))
            with log.open("ab") as stream:
                stream.write(b"Peer session ended: Advanced invitation exhausted\n")
            self.assertTrue(invitation_exhaustion_observed(log, offset))

    def test_invariants_reject_wrong_admission_even_if_client_reports_pending(self):
        baseline = dict(pending_ids=["first"], first_id="first", remaining=0, members=[],
                        first_role="pending", second_role="connecting",
                        first_has_file=False, second_has_file=False)
        require_unapproved_invitation(**baseline)
        require_unapproved_invitation(**{**baseline, "second_role": "denied"})
        require_unapproved_invitation(**{**baseline, "second_role": "pending"})
        for invalid in (
            {"pending_ids": ["first", "second"], "second_role": "pending"},
            {"pending_ids": ["second"]},
            {"remaining": 1},
            {"members": ["second"]},
            {"first_role": "connecting"},
            {"second_role": "write"},
            {"second_role": "read"},
            {"second_has_file": True},
            {"first_has_file": True},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(AssertionError):
                require_unapproved_invitation(**{**baseline, **invalid})
