# SPDX-License-Identifier: MPL-2.0
"""Closed write-grant ancestry for authenticated advanced-pq snapshots."""

from collections.abc import Mapping, Sequence
from enum import Enum


class Cutoff(Enum):
    HISTORICAL_ONLY = "historical-only"
    OUTSIDE = "outside"
    INCOMPLETE = "incomplete"


def closed_grant_cutoff(
    candidate: bytes,
    signed_heads: Sequence[bytes],
    verified_parents: Mapping[bytes, Sequence[bytes]],
    max_nodes: int,
    max_edges: int,
) -> Cutoff:
    """Search verified parents of the closing revision's accepted heads.

    The caller must authenticate the closing ACL revision, validate the
    candidate's original write grant and supply only verified same-share,
    same-protocol headers. Missing headers must be absent, not empty parents.
    Even a match supplies historical evidence only, not live write permission.
    """
    if len(signed_heads) > max_nodes:
        return Cutoff.INCOMPLETE

    pending = list(dict.fromkeys(signed_heads))
    seen = set(pending)
    incomplete = False
    while pending:
        node = pending.pop()
        parents = verified_parents.get(node)
        if parents is None:
            incomplete = True
            continue
        if node == candidate:
            return Cutoff.HISTORICAL_ONLY
        if len(parents) > max_edges:
            return Cutoff.INCOMPLETE
        max_edges -= len(parents)
        for parent in parents:
            if parent not in seen:
                if len(seen) == max_nodes:
                    return Cutoff.INCOMPLETE
                seen.add(parent)
                pending.append(parent)
    return Cutoff.INCOMPLETE if incomplete else Cutoff.OUTSIDE


class ClosedHeadReview(Enum):
    NO_CONFLICT = "no-conflict"
    PRESERVE_CONFLICT = "preserve-conflict"
    DEFER = "defer"


def review_closed_grant_heads(
    local_heads: Sequence[bytes],
    signed_heads: Sequence[bytes],
    verified_parents: Mapping[bytes, Sequence[bytes]],
    max_nodes: int,
    max_edges: int,
) -> ClosedHeadReview:
    """Check every retained local head for the exact newly closed grant.

    Revocation must already be enforced; this never authorizes a write,
    installation or file serving. Inputs must be authenticated same-share
    summaries under the share lock, including all retained local heads for
    this grant. Preserve all local edits/checkpoints and pause automatic
    publication and disputed installation on either conflict or defer.
    A missing header is not proof of an excluded branch.
    """
    if max_nodes < 0 or max_edges < 0:
        return ClosedHeadReview.DEFER
    if len(local_heads) > max_nodes or len(signed_heads) > max_nodes:
        return ClosedHeadReview.DEFER
    remaining = set(local_heads)
    if not remaining:
        return ClosedHeadReview.NO_CONFLICT

    pending = list(dict.fromkeys(signed_heads))
    seen = set(pending)
    incomplete = False
    while pending:
        node = pending.pop()
        parents = verified_parents.get(node)
        if parents is None:
            incomplete = True
            continue
        remaining.discard(node)
        if not remaining:
            return ClosedHeadReview.NO_CONFLICT
        if len(parents) > max_edges:
            return ClosedHeadReview.DEFER
        max_edges -= len(parents)
        for parent in parents:
            if parent not in seen:
                if len(seen) == max_nodes:
                    return ClosedHeadReview.DEFER
                seen.add(parent)
                pending.append(parent)
    return ClosedHeadReview.DEFER if incomplete else ClosedHeadReview.PRESERVE_CONFLICT


class AclResult(Enum):
    ADVANCE = "advance"
    REPLAY = "replay"
    NEED_HISTORY = "need-history"
    FORK = "fork"
    PAUSED = "paused"
    INVALID = "invalid"


def classify_acl_revision(
    epoch: int,
    digest: bytes,
    previous: bytes | None,
    tip: tuple[int, bytes] | None,
    verified_prefix: Mapping[int, bytes],
    fork_pending: bool,
) -> AclResult:
    """Classify one already authenticated owner revision for this share.

    The tip and retained prefix come from the accepted checkpoint. The caller
    verifies signatures and membership semantics separately. ADVANCE permits
    only the next verification/commit step, never effective file access.
    """
    if not 0 < epoch < 1 << 63 or (epoch == 1) != (previous is None) or digest == previous:
        return AclResult.INVALID
    if fork_pending:
        return AclResult.PAUSED
    if tip is None:
        return AclResult.ADVANCE if epoch == 1 else AclResult.NEED_HISTORY

    tip_epoch, tip_digest = tip
    if epoch <= tip_epoch:
        known = tip_digest if epoch == tip_epoch else verified_prefix.get(epoch)
        if known is None:
            return AclResult.NEED_HISTORY
        return AclResult.REPLAY if known == digest else AclResult.FORK

    if epoch == tip_epoch + 1 and previous == tip_digest:
        return AclResult.ADVANCE
    return AclResult.NEED_HISTORY


class GrantResult(Enum):
    CONTINUING = "continuing"
    HISTORICAL_ONLY = "historical-only"
    REJECT = "reject"
    NEED_HISTORY = "need-history"


def classify_write_grant(
    candidate: bytes,
    cited_revision: tuple[int, bytes],
    accepted_tip: tuple[int, bytes],
    revisions: Sequence[tuple[int, bytes, bytes | None, bool, Sequence[bytes] | None]],
    verified_parents: Mapping[bytes, Sequence[bytes]],
    max_revisions: int, max_nodes: int, max_edges: int,
) -> GrantResult:
    """Check continuity of one already authenticated snapshot's exact grant.

    Each revision describes (epoch, digest, previous, exact grant active,
    newly signed cutoff heads or None). The caller must verify signatures,
    extract the exact member/device/file-key/grant binding, and validate
    grant ID freshness before this check. Only the contiguous authenticated
    range from the snapshot's cited revision to the accepted tip is supplied.
    A continuing result is not authorization to install or serve a snapshot:
    its ancestry, contents and checkpoint still require verification. This
    classification neither resolves an ACL fork nor delays revocation.
    """
    if not 0 < cited_revision[0] <= accepted_tip[0] < 1 << 63:
        return GrantResult.REJECT
    count = accepted_tip[0] - cited_revision[0] + 1
    if len(revisions) != count or count > max_revisions:
        return GrantResult.NEED_HISTORY
    previous_digest = None
    seen_digests = set()
    closing_heads = None
    for index, (epoch, digest, previous, active, cutoff) in enumerate(revisions):
        if epoch != cited_revision[0] + index:
            return GrantResult.NEED_HISTORY
        if (epoch == 1) != (previous is None) or previous == digest or digest in seen_digests:
            return GrantResult.REJECT
        if not index and previous is not None:
            seen_digests.add(previous)
        seen_digests.add(digest)
        if index and previous != previous_digest:
            return GrantResult.NEED_HISTORY
        if not isinstance(active, bool):
            return GrantResult.REJECT
        if not index and (digest != cited_revision[1] or not active):
            return GrantResult.REJECT
        if active:
            if closing_heads is not None or cutoff is not None:
                return GrantResult.REJECT
        elif closing_heads is None:
            if cutoff is None:
                return GrantResult.REJECT
            closing_heads = cutoff
        elif cutoff is not None:
            return GrantResult.REJECT
        previous_digest = digest
    if previous_digest != accepted_tip[1]:
        return GrantResult.NEED_HISTORY
    if closing_heads is None:
        return GrantResult.CONTINUING
    outcome = closed_grant_cutoff(candidate, closing_heads, verified_parents, max_nodes, max_edges)
    return {
        Cutoff.HISTORICAL_ONLY: GrantResult.HISTORICAL_ONLY,
        Cutoff.OUTSIDE: GrantResult.REJECT,
        Cutoff.INCOMPLETE: GrantResult.NEED_HISTORY,
    }[outcome]
