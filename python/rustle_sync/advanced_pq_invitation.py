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


@dataclass(frozen=True)
class Invitation:
    phase: Phase
    applicant: bytes | None = None

    def __post_init__(self):
        if (self.phase is Phase.UNUSED) != (self.applicant is None):
            raise ValueError("Invalid invitation state")


def request(state: Invitation, verified_applicant: bytes | None, *, proves_secret: bool, expired: bool) -> Decision:
    """Decide a fresh authenticated exchange, not a raw request or replay.

    Only the transaction that reserves an unused invitation may return a
    pending result. Re-read and reclassify if another transaction wins.
    An authenticated, bound retry may read the decision without consuming
    another use or disclosing the decision to any other applicant.
    """
    if verified_applicant is None:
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
    if state.phase is not Phase.PENDING or bound_applicant is None or bound_applicant != state.applicant:
        return Decision.REJECT
    if approve:
        return Decision.REJECT if expired else Decision.APPROVE
    return Decision.DENY
