# SPDX-License-Identifier: MPL-2.0
"""Experimental ADR 0004 ancestry logic; not connected to live sync.

A caller must verify the pinned descriptor, both signatures and the inventory
before admitting a candidate. Recognition of a canonical header is not
authentication.
"""

import hashlib
from dataclasses import dataclass
from enum import Enum

_ORIGIN = b"rustle-sync/v5/origin\0"
_SNAPSHOT = b"rustle-sync/v5/snapshot\0"
_MAX_PARENTS = 64
_MAX_HEADS = 1024
_ID_LEN = 32
_HEADER_PREFIX_LEN = len(_SNAPSHOT) + 2 * _ID_LEN + 2


def _check_id(value: bytes) -> None:
    if type(value) is not bytes or len(value) != _ID_LEN:
        raise ValueError("expected 32-byte ID")


def origin(share_id: bytes) -> bytes:
    _check_id(share_id)
    return hashlib.sha256(_ORIGIN + share_id).digest()


@dataclass(frozen=True)
class Header:
    share_id: bytes
    inventory_root: bytes
    parents: tuple[bytes, ...]

    def __post_init__(self):
        _check_id(self.share_id)
        _check_id(self.inventory_root)
        if type(self.parents) is not tuple or not 1 <= len(self.parents) <= _MAX_PARENTS:
            raise ValueError("invalid parent count")
        for parent in self.parents:
            _check_id(parent)
        if any(left >= right for left, right in zip(self.parents, self.parents[1:])):
            raise ValueError("parents not strictly increasing")
        if len(self.parents) > 1 and origin(self.share_id) in self.parents:
            raise ValueError("origin cannot be mixed with snapshot parents")

    def to_bytes(self) -> bytes:
        return (_SNAPSHOT + self.share_id + self.inventory_root
                + len(self.parents).to_bytes(2, "big") + b"".join(self.parents))

    @classmethod
    def parse(cls, message: bytes) -> "Header":
        if (type(message) is not bytes or not message.startswith(_SNAPSHOT)
                or not _HEADER_PREFIX_LEN <= len(message) <= _HEADER_PREFIX_LEN + _MAX_PARENTS * _ID_LEN):
            raise ValueError("invalid snapshot header")
        offset = len(_SNAPSHOT)
        share_id = message[offset:offset + 32]
        root = message[offset + 32:offset + 64]
        count = int.from_bytes(message[offset + 64:_HEADER_PREFIX_LEN], "big")
        if len(message) != _HEADER_PREFIX_LEN + count * _ID_LEN:
            raise ValueError("invalid snapshot header length")
        parents = tuple(message[i:i + 32] for i in range(_HEADER_PREFIX_LEN, len(message), 32))
        return cls(share_id, root, parents)

    def snapshot_id(self) -> bytes:
        return hashlib.sha256(self.to_bytes()).digest()


class Outcome(Enum):
    RESUME = "resume"
    REPLAY = "replay"
    ADVANCE = "advance"
    CONFLICT = "conflict"
    DEFER = "defer"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    heads: tuple[bytes, ...]
    installable: bytes | None = None


class PlanAction(Enum):
    RESUME = "resume"
    SUSPEND = "suspend"
    REPLACE = "replace"
    DEFER = "defer"


class ExternalCheckpointAction(Enum):
    COMPARE_AND_SWAP = "compare-and-swap"
    RECORD_CONFIRMED = "record-confirmed"
    RECONCILE = "reconcile"
    DEFER = "defer"


class PathAction(Enum):
    UNFINISHED = "unfinished"
    COMPLETE = "complete"
    BLOCK = "block"


def reconcile_install_path(
    *, phase: str, proves_before: bool, proves_after: bool
) -> PathAction:
    """Use verified path evidence under the share lock, not timestamps.

    False is not proof of absence. A recorded completed deletion is never
    retried, including when a local file has since reappeared.
    """
    if phase == "blocked":
        return PathAction.BLOCK
    if phase == "complete":
        return PathAction.COMPLETE if proves_after else PathAction.BLOCK
    if phase != "planned":
        raise ValueError("invalid installation phase")
    if proves_after:
        return PathAction.COMPLETE
    return PathAction.UNFINISHED if proves_before else PathAction.BLOCK


class History:
    """Ancestry index for caller-verified ADR 0003 v5 snapshots only."""

    def __init__(self, share_id: bytes, *, max_headers: int = 100_000):
        self._share = share_id
        self._graph = _ParentGraph(origin(share_id), max_headers)

    def add_verified_header(self, header: Header) -> bytes | None:
        if type(header) is not Header:
            raise ValueError("expected a v5 header")
        if header.share_id != self._share:
            raise ValueError("foreign share")
        return self._graph.add_verified(header.snapshot_id(), header.parents)

    def reconcile_trusted_heads(
        self, local: tuple[bytes, ...], external: tuple[bytes, ...], *, budget: int = 100_000
    ) -> tuple[bytes, ...] | None:
        """Join already authenticated v5 checkpoints, without install authority."""
        return self._graph.reconcile_trusted_heads(local, external, budget=budget)

    def plan_external_checkpoint_update(
        self, previous: tuple[bytes, ...], proposed: tuple[bytes, ...],
        local: tuple[bytes, ...], external: tuple[bytes, ...] | None,
        *, budget: int = 100_000,
    ) -> ExternalCheckpointAction:
        """Classify recovery of a durable, not-yet-visible checkpoint intent.

        The caller holds the share lock, validates the persisted intent bound
        to this share and its previous heads, and supplies the latest local
        heads and a freshly authenticated independent record for this share.
        None represents unavailable or unverified external evidence. A
        comparison or confirmation is only the next step, not permission to
        publish or install. The caller must either complete the conditional
        external update (never unconditional) or verify the record already
        has the proposed value, then durably record confirmation locally.
        """
        return self._graph.plan_external_checkpoint_update(
            previous, proposed, local, external, budget=budget,
        )

    def decide(self, heads: tuple[bytes, ...], candidate: bytes, *, budget: int = 100_000) -> Decision:
        return self._graph.decide(heads, candidate, budget=budget)


    def plan_interrupted_install(
        self, pending: bytes, previous_heads: tuple[bytes, ...],
        current_heads: tuple[bytes, ...], *, budget: int = 100_000,
    ) -> PlanAction:
        """Classify a pending plan using already verified checkpoints.

        This neither resumes writes nor advances the applied snapshot. The
        caller must persist plan transitions and recheck evidence under lock.
        """
        return self._graph.plan_interrupted_install(pending, previous_heads, current_heads, budget)


class _ParentGraph:
    """Format-neutral graph of already verified edges; not an acceptance gate.

    Each share format supplies its own verified IDs and origin. An advanced-pq
    caller additionally needs a signed ACL verifier before using these rules.
    """

    def __init__(self, origin_id: bytes, max_headers: int):
        self._origin = origin_id
        self._parents: dict[bytes, tuple[bytes, ...]] = {}
        self._max_headers = max_headers

    def add_verified(self, candidate: bytes, parents: tuple[bytes, ...]) -> bytes | None:
        if candidate == self._origin or candidate in parents:
            raise ValueError("cyclic snapshot ancestry")
        if candidate in self._parents:
            return candidate
        if (len(self._parents) >= self._max_headers or
                any(p != self._origin and p not in self._parents for p in parents)):
            return None
        self._parents[candidate] = parents
        return candidate

    def _validate_heads(self, heads: tuple[bytes, ...]) -> None:
        if not 1 <= len(heads) <= _MAX_HEADS:
            raise ValueError("invalid head count")
        for head in heads:
            _check_id(head)
        if any(a >= b for a, b in zip(heads, heads[1:])):
            raise ValueError("invalid current heads")
        if len(heads) > 1 and self._origin in heads:
            raise ValueError("origin cannot be mixed with snapshot heads")


    def plan_interrupted_install(
        self, pending: bytes, previous_heads: tuple[bytes, ...],
        current_heads: tuple[bytes, ...], budget: int,
    ) -> PlanAction:
        self._validate_heads(previous_heads)
        self._validate_heads(current_heads)
        if pending not in self._parents or any(
            h != self._origin and h not in self._parents for h in (*previous_heads, *current_heads)
        ):
            return PlanAction.DEFER
        remaining = [budget]
        if (not self._maximal_heads(previous_heads, remaining)
                or not self._maximal_heads(current_heads, remaining)):
            return PlanAction.DEFER
        if len(current_heads) > 1:
            return PlanAction.SUSPEND
        target = current_heads[0]
        if target == self._origin:
            return PlanAction.DEFER
        required = set(previous_heads) | {pending}
        required.discard(target)
        if required:
            ancestors = self._ancestors(target, remaining)
            if ancestors is None or not required <= ancestors:
                return PlanAction.DEFER
        return PlanAction.RESUME if target == pending else PlanAction.REPLACE


    def _ancestors(self, start: bytes, budget: list[int]) -> set[bytes] | None:
        visited: set[bytes] = set()
        stack = [start]
        while stack:
            for parent in self._parents.get(stack.pop(), ()):
                if budget[0] <= 0:
                    return None
                budget[0] -= 1
                if parent not in visited:
                    visited.add(parent)
                    stack.append(parent)
        return visited

    def _maximal_heads(self, heads, budget):
        # A durable checkpoint must be an antichain. Never normalize
        # corrupt input into a checkpoint that could authorize changes.
        if len(heads) == 1:
            return True
        members = set(heads)
        for head in heads:
            older = self._ancestors(head, budget)
            if older is None or not members.isdisjoint(older):
                return False
        return True

    def reconcile_trusted_heads(
        self, local: tuple[bytes, ...], external: tuple[bytes, ...], *, budget: int = 100_000
    ) -> tuple[bytes, ...] | None:
        """Return the maximal union, or defer without advancing either checkpoint.

        This is only the graph join. The caller must authenticate the external
        checkpoint and its freshness; a successful join does not permit install.
        """
        self._validate_heads(local)
        self._validate_heads(external)
        combined = set(local).union(external)
        if any(h != self._origin and h not in self._parents for h in combined):
            return None
        remaining = [budget]
        if not self._maximal_heads(local, remaining) or not self._maximal_heads(external, remaining):
            return None
        maximal = combined.copy()
        # Stable order also keeps results aligned with the Rust implementation.
        for item in sorted(combined):
            older = self._ancestors(item, remaining)
            if older is None:
                return None
            maximal.difference_update(older)
        return tuple(sorted(maximal)) if len(maximal) <= _MAX_HEADS else None

    def plan_external_checkpoint_update(self, previous, proposed, local, external, *, budget):
        self._validate_heads(previous)
        self._validate_heads(proposed)
        self._validate_heads(local)
        if external is not None:
            self._validate_heads(external)
        if external is None or local != proposed or proposed == previous:
            return ExternalCheckpointAction.DEFER
        # Prove the pending value does not discard any previously accepted
        # branch. This also validates both antichains and all referenced heads.
        if self.reconcile_trusted_heads(previous, proposed, budget=budget) != proposed:
            return ExternalCheckpointAction.DEFER
        if external == previous:
            return ExternalCheckpointAction.COMPARE_AND_SWAP
        if external == proposed:
            return ExternalCheckpointAction.RECORD_CONFIRMED
        # A mismatch is not a CAS failure to retry blindly. Reconcile
        # authenticated history first, preserving both sets of heads.
        return ExternalCheckpointAction.RECONCILE

    def decide(self, heads: tuple[bytes, ...], candidate: bytes, *, budget: int = 100_000) -> Decision:
        self._validate_heads(heads)
        _check_id(candidate)
        if (candidate not in self._parents or
                any(h != self._origin and h not in self._parents for h in heads)):
            return Decision(Outcome.DEFER, heads)
        remaining = [budget]
        if not self._maximal_heads(heads, remaining):
            return Decision(Outcome.DEFER, heads)
        if candidate in heads:
            return Decision(Outcome.RESUME, heads, candidate if len(heads) == 1 else None)

        older = self._ancestors(candidate, remaining)
        if older is None:
            return Decision(Outcome.DEFER, heads)
        concurrent = []
        for head in heads:
            if head in older:
                continue
            head_ancestors = self._ancestors(head, remaining)
            if head_ancestors is None:
                return Decision(Outcome.DEFER, heads)
            if candidate in head_ancestors:
                return Decision(Outcome.REPLAY, heads)
            concurrent.append(head)
        if len(concurrent) == _MAX_HEADS:
            return Decision(Outcome.DEFER, heads)
        if concurrent:
            return Decision(Outcome.CONFLICT, tuple(sorted([*concurrent, candidate])))
        return Decision(Outcome.ADVANCE, (candidate,), candidate)
