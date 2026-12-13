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
