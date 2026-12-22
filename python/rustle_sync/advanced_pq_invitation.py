# SPDX-License-Identifier: MPL-2.0
"""Decisions for already authenticated ADR 0005 invitation exchanges."""

from dataclasses import dataclass
from enum import Enum


class Phase(Enum):
    UNUSED = "unused"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


class Decision(Enum):
    RESERVE = "reserve"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    APPROVE = "approve"
    DENY = "deny"
    REJECT = "reject"


def _valid_applicant(applicant: bytes | None) -> bool:
    return isinstance(applicant, bytes) and len(applicant) == 32


@dataclass(frozen=True)
class Invitation:
    phase: Phase
    applicant: bytes | None = None

    def __post_init__(self):
        if (self.phase is Phase.UNUSED) != (self.applicant is None):
            raise ValueError("Invalid invitation state")
        if self.applicant is not None and not _valid_applicant(self.applicant):
            raise ValueError("Invalid applicant identifier")


def request(state: Invitation, verified_applicant: bytes | None, *, proves_secret: bool, expired: bool) -> Decision:
    """Decide a fresh authenticated exchange, not a raw request or replay.

    Only the transaction that reserves an unused invitation may return a
    pending result. Re-read and reclassify if another transaction wins.
    An authenticated, bound retry may read the decision without consuming
    another use or disclosing the decision to any other applicant.
    """
    if not _valid_applicant(verified_applicant):
        return Decision.REJECT
    if state.phase is Phase.UNUSED:
        return Decision.RESERVE if proves_secret and not expired else Decision.REJECT
    if verified_applicant != state.applicant:
        return Decision.REJECT
    return {
        Phase.PENDING: Decision.PENDING,
        Phase.APPROVED: Decision.APPROVED,
        Phase.DENIED: Decision.DENIED,
    }[state.phase]


def owner_decision(state: Invitation, bound_applicant: bytes | None, *, approve: bool, expired: bool) -> Decision:
    """Classify a verified owner decision under the same invitation lock.

    A successful result still requires atomic persistence and consumption.
    APPROVE is not authorization to serve files.
    """
    if state.phase is not Phase.PENDING or not _valid_applicant(bound_applicant) or bound_applicant != state.applicant:
        return Decision.REJECT
    if approve:
        return Decision.REJECT if expired else Decision.APPROVE
    return Decision.DENY


class ApplicantDecision(Enum):
    NO_DECISION = "no-decision"
    REJECT = "reject"
    CHECK_APPROVAL = "check-approval"
    STAGE_DENIAL = "stage-denial"


def classify_applicant_decision(
    state: Invitation, *, approve: bool | None, live_request: bool,
    statement_matches: bool, ed25519_verified: bool, ml_dsa_65_verified: bool,
) -> ApplicantDecision:
    """Classify downstream work, not verify signatures or update state.

    The caller must match every bound field and verify both signatures on
    the same canonical statement under the pinned authority keys. This
    policy is not wired to a daemon and never grants access or consumes
    a secret. An approval still needs credential, ACL and checkpoint checks.
    """
    if approve is None:
        return ApplicantDecision.NO_DECISION
    if (state.phase is not Phase.PENDING or not isinstance(approve, bool)
            or not all(flag is True for flag in
                       (live_request, statement_matches, ed25519_verified, ml_dsa_65_verified))):
        return ApplicantDecision.REJECT
    return ApplicantDecision.CHECK_APPROVAL if approve else ApplicantDecision.STAGE_DENIAL


def stage_verified_record(connection, folder: str, *, expected: bytes, replacement: bytes) -> bool:
    """Stage a conditional update; False means re-read and reclassify.

    The caller must verify both records, the invitation transition and the
    immutable share identity under the share lock. This function owns neither
    the transaction nor its commit. It is only a storage primitive
    and is not evidence of enrollment by itself.
    """
    from .codec import decode, encode

    def valid_integers(value):
        if isinstance(value, int):
            return -(1 << 63) <= value < (1 << 63)
        if isinstance(value, dict):
            return all(map(valid_integers, value.values()))
        if isinstance(value, list):
            return all(map(valid_integers, value))
        return True

    if not connection.in_transaction:
        raise ValueError("Invitation update needs an explicit transaction")
    for raw in (expected, replacement):
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("Invalid advanced-pq record")
        record = decode(raw)
        if (not isinstance(record, dict) or record.get(b"protocol") != b"advanced-pq"
                or record.get(b"version") != 1 or not valid_integers(record)
                or encode(record) != raw):
            raise ValueError("Invalid advanced-pq record")
    if expected == replacement:
        raise ValueError("Invitation update must change the record")
    count = connection.execute(
        "UPDATE advanced_shares SET data=? WHERE folder=? AND data=?",
        (replacement, folder, expected),
    ).rowcount
    return count == 1


def enrollment_decision_statement(
    *, approve: bool, suite: bytes, share_id: bytes, invitation_id: bytes,
    access_ed25519: bytes, access_ml_dsa_65: bytes,
    file_ed25519: bytes | None = None, file_ml_dsa_65: bytes | None = None,
) -> bytes:
    """Build draft canonical bytes from the locally pinned request.

    This experimental encoding is not a wire contract. The caller must
    validate the suite, invitation, public keys and pending request; exact
    equality does not authenticate a signature or grant access.
    """
    from .codec import encode

    def sized(value, minimum, maximum):
        return isinstance(value, bytes) and minimum <= len(value) <= maximum

    if not (
        isinstance(approve, bool) and sized(suite, 1, 64)
        and sized(share_id, 32, 32) and sized(invitation_id, 1, 64)
        and sized(access_ed25519, 32, 32) and sized(access_ml_dsa_65, 1952, 1952)
        and ((file_ed25519 is None and file_ml_dsa_65 is None)
             or (sized(file_ed25519, 32, 32) and sized(file_ml_dsa_65, 1952, 1952)))
    ):
        raise ValueError("Invalid enrollment decision binding")
    return encode({
        b"domain": b"rustle-sync/advanced-pq/draft/enrollment-decision",
        b"protocol": b"advanced-pq", b"version": 1, b"suite": suite,
        b"share": share_id, b"invitation": invitation_id,
        b"decision": b"approve" if approve else b"deny",
        b"access-ed25519": access_ed25519, b"access-ml-dsa-65": access_ml_dsa_65,
        b"file-ed25519": file_ed25519 or b"", b"file-ml-dsa-65": file_ml_dsa_65 or b"",
    })
