# SPDX-License-Identifier: MPL-2.0
"""Read-only leaf evidence for interrupted snapshot installation on Linux."""
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import os
import stat

from .snapshot_history import History, PlanAction, reconcile_install_path


@dataclass(frozen=True)
class Regular:
    fingerprint: tuple[int, ...]
    digest: bytes


# None is unknown rather than absence. A concrete absent observation can
# only come from an absent leaf in the already resolved parent.
ABSENT = "absent"


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def observe_regular_leaf(parent_fd: int, name: bytes, *, byte_limit: int):
    """Observe under the share lock and a verified parent; never write."""
    if (not name or name in (b".", b"..") or b"/" in name or b"\0" in name
            or byte_limit < 0):
        return None
    try:
        leading = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return ABSENT
    except OSError:
        return None
    if not stat.S_ISREG(leading.st_mode) or not 0 <= leading.st_size <= byte_limit:
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except OSError:
        return None
    try:
        initial = os.fstat(fd)
        if _fingerprint(initial) != _fingerprint(leading):
            return None
        digest = sha256()
        remaining = initial.st_size
        while remaining:
            block = os.read(fd, min(remaining, 65536))
            if not block:
                return None
            digest.update(block)
            remaining -= len(block)
        after = os.fstat(fd)
        path = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        fingerprint = _fingerprint(initial)
        if _fingerprint(after) != fingerprint or _fingerprint(path) != fingerprint:
            return None
        return Regular(fingerprint, digest.digest())
    except OSError:
        return None
    finally:
        os.close(fd)


def observe_regular_path(root_fd: int, path: bytes, *, byte_limit: int):
    """Observe below a verified, pinned root under the share lock.

    A missing ancestor is unknown, not evidence of a deleted leaf. Recheck
    each directory entry after reading so a detached parent cannot prove a
    path result. This read does not authorize a later filesystem mutation.
    """
    if not 0 < len(path) < 4096 or b"\0" in path:
        return None
    parts = path.split(b"/")
    if len(parts) > 256 or any(part in (b"", b".", b"..") for part in parts):
        return None
    chain = []
    parent = root_fd
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            chain.append((parent, part, child))
            parent = child
        leaf_parent = parent
        leaf = parts[-1]
        result = observe_regular_leaf(leaf_parent, leaf, byte_limit=byte_limit)
        if result is None:
            return None
        for parent, part, child in reversed(chain):
            opened = os.fstat(child)
            named = os.stat(part, dir_fd=parent, follow_symlinks=False)
            if (not stat.S_ISDIR(named.st_mode)
                    or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
                return None
        # The leaf may have changed while rechecking the parent chain.
        try:
            final = os.stat(leaf, dir_fd=leaf_parent, follow_symlinks=False)
        except FileNotFoundError:
            return ABSENT if result == ABSENT else None
        if isinstance(result, Regular) and _fingerprint(final) == result.fingerprint:
            return result
        return None
    except OSError:
        return None
    finally:
        for _, _, child in reversed(chain):
            os.close(child)


def reconcile_observed_path(*, phase, before, after, observed):
    """Unknown observations never match, even against unknown records."""
    return reconcile_install_path(
        phase=phase, proves_before=observed is not None and observed == before,
        proves_after=observed is not None and observed == after,
    )


class RecoveryAction(Enum):
    UNFINISHED = "unfinished"
    VERIFY_RESULT = "verify_result"
    COMPLETE = "complete"
    BLOCK = "block"


@dataclass(frozen=True)
class PathCheckpoint:
    """Per-path recovery evidence, scoped by the caller to a locked plan.

    The expected result is known before installation. The observed result is
    recorded only after syncing the completed operation and parent directory.
    This component validates/classifies records; it does not persist them.
    """

    operation: str
    expected_digest: bytes | None
    before: Regular | str
    phase: str
    result: Regular | str | None = None

    def __post_init__(self):
        if not (self.operation == "replace" and type(self.expected_digest) is bytes
                and len(self.expected_digest) == 32
                or self.operation == "delete" and self.expected_digest is None):
            raise ValueError("invalid expected result")
        if not _known_observation(self.before):
            raise ValueError("invalid before observation")
        if self.phase not in ("planned", "complete", "blocked"):
            raise ValueError("invalid installation phase")
        if (self.result is not None and
                (not _known_observation(self.result) or not self._matches_expected(self.result))):
            raise ValueError("invalid recorded result")
        if (self.phase == "planned" and self.result is not None
                or self.phase == "complete" and self.result is None):
            raise ValueError("invalid phase/result combination")

    def _matches_expected(self, observed):
        if self.operation == "delete":
            return observed == ABSENT
        return isinstance(observed, Regular) and observed.digest == self.expected_digest

    def recover(self, observed) -> RecoveryAction:
        """Classify under the share lock; no result alone authorizes a write.

        A matching digest after interruption is evidence to verify, not a
        completed checkpoint. The caller must verify the required metadata,
        sync the result/parent, and record the exact observation first.
        """
        if self.phase == "blocked" or not _known_observation(observed):
            return RecoveryAction.BLOCK
        if self.phase == "complete":
            return RecoveryAction.COMPLETE if observed == self.result else RecoveryAction.BLOCK
        # Same bytes can still require metadata changes. The old fingerprint
        # proves an unfinished operation, even if its digest already matches.
        if observed == self.before:
            return RecoveryAction.UNFINISHED
        if self._matches_expected(observed):
            return RecoveryAction.VERIFY_RESULT
        return RecoveryAction.BLOCK


    def successor_base(self, observed):
        """Select the recorded base for retiring a plan, under the share lock.

        Call only after history proves a new sole successor covering all
        heads. Unknown, blocked, modified or not-yet-verified paths retain
        their conflict/evidence instead of becoming a new baseline.
        The caller still must durably replace the plan in one transaction.
        """
        action = self.recover(observed)
        if action == RecoveryAction.UNFINISHED:
            return action, self.before
        if action == RecoveryAction.COMPLETE:
            return action, self.result
        return action, None


def _known_observation(observed):
    return observed == ABSENT or (
        isinstance(observed, Regular) and type(observed.digest) is bytes
        and len(observed.digest) == 32 and type(observed.fingerprint) is tuple
        and len(observed.fingerprint) == 6
        and all(type(field) is int and -(1 << 127) <= field < (1 << 127)
                for field in observed.fingerprint)
    )


_MAX_PLAN_PATHS = 100_000
_MAX_PLAN_PATH_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class SuccessorPath:
    """A previous plan record and its independently classified successor base."""

    path: bytes
    previous: PathCheckpoint
    action: RecoveryAction
    base: Regular | str | None


def successor_plan_bases(
    history: History, pending: bytes, previous_heads: tuple[bytes, ...],
    current_heads: tuple[bytes, ...], records: tuple[tuple[bytes, PathCheckpoint], ...],
    observations: dict[bytes, Regular | str | None], *, budget: int = 100_000,
) -> tuple[SuccessorPath, ...] | None:
    """Prepare every old regular-file path for replacement, not a durable plan.

    Only a fully verified sole successor can retire the old plan. In particular,
    a caller cannot request bases for just the paths in the new inventory:
    blocked paths, missing observations and old deletion evidence must survive
    the transition whether or not the successor contains the old path.
    The caller holds the share lock, supplies the complete durable old plan
    and fresh observations, and still needs an atomic protected-store commit.
    """
    if history.plan_interrupted_install(pending, previous_heads, current_heads,
                                        budget=budget) is not PlanAction.REPLACE:
        return None
    return _classify_plan_bases(records, observations)


def _classify_plan_bases(records, observations):
    if (type(records) is not tuple or type(observations) is not dict
            or len(records) > _MAX_PLAN_PATHS or len(observations) > len(records)):
        raise ValueError("invalid or oversized successor plan")
    old = {}
    total = 0
    for path, record in records:
        if (type(path) is not bytes or not 0 < len(path) < 4096 or b"\0" in path
                or not isinstance(record, PathCheckpoint)):
            raise ValueError("invalid successor path record")
        parts = path.split(b"/")
        if len(parts) > 256 or any(part in (b"", b".", b"..") for part in parts):
            raise ValueError("invalid successor path")
        total += len(path)
        if total > _MAX_PLAN_PATH_BYTES or path in old:
            raise ValueError("duplicate or oversized successor plan")
        old[path] = record
    if not observations.keys() <= old.keys():
        raise ValueError("observation is outside the old plan")
    result = []
    for path in sorted(old):
        # This component only knows regular-file leaves, not directory
        # transformations. Reject an overlapping plan instead of losing
        # evidence while flattening a file/descendant collision.
        parts = path.split(b"/")
        if any(b"/".join(parts[:i]) in old for i in range(1, len(parts))):
            raise ValueError("overlapping regular-file paths")
        previous = old[path]
        action, base = previous.successor_base(observations.get(path))
        result.append(SuccessorPath(path, previous, action, base))
    return tuple(result)


@dataclass(frozen=True)
class ReplacementPath:
    path: bytes
    previous: SuccessorPath | None
    proposed: PathCheckpoint | None
    ready: bool


@dataclass(frozen=True)
class ReplacementPlan:
    pending: bytes
    previous_heads: tuple[bytes, ...]
    target: bytes
    paths: tuple[ReplacementPath, ...]


def prepare_successor_plan(
    history: History, pending: bytes, previous_heads: tuple[bytes, ...],
    current_heads: tuple[bytes, ...], records: tuple[tuple[bytes, PathCheckpoint], ...],
    proposed: tuple[tuple[bytes, PathCheckpoint], ...],
    observations: dict[bytes, Regular | str | None], *, budget: int = 100_000,
) -> ReplacementPlan | None:
    """Prepare a complete replacement candidate for a future atomic commit.

    Proposed records must be planned operations built from the verified new
    inventory and a trusted baseline, not from arbitrary current filesystem
    contents. Retain omitted and blocked old records. Exposing a ready row
    here never authorizes filesystem writes or committing a new applied ID.
    """
    if history.plan_interrupted_install(pending, previous_heads, current_heads,
                                        budget=budget) is not PlanAction.REPLACE:
        return None
    if type(records) is not tuple or type(proposed) is not tuple or type(observations) is not dict:
        raise ValueError("invalid replacement plan")
    if len(records) > _MAX_PLAN_PATHS or len(proposed) > _MAX_PLAN_PATHS:
        raise ValueError("oversized replacement plan")
    if len(observations) > _MAX_PLAN_PATHS:
        raise ValueError("oversized replacement observations")
    # Use the same leaf constraints for both sets and their union.
    for sequence in (records, proposed):
        if any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not bytes
               for row in sequence):
            raise ValueError("invalid replacement path record")
    old = dict(records)
    new = dict(proposed)
    if len(old) != len(records) or len(new) != len(proposed):
        raise ValueError("duplicate replacement path")
    paths = old.keys() | new.keys()
    if len(paths) > _MAX_PLAN_PATHS or not observations.keys() <= paths:
        raise ValueError("invalid replacement paths or observations")
    if any(type(path) is not bytes or not 0 < len(path) < 4096 or b"\0" in path
           or len(path.split(b"/")) > 256
           or any(piece in (b"", b".", b"..") for piece in path.split(b"/"))
           for path in paths):
        raise ValueError("invalid replacement path")
    if sum(map(len, paths)) > _MAX_PLAN_PATH_BYTES:
        raise ValueError("oversized replacement path bytes")
    for path in paths:
        parts = path.split(b"/")
        if any(b"/".join(parts[:i]) in paths for i in range(1, len(parts))):
            raise ValueError("overlapping replacement paths")
    if any(not isinstance(row, PathCheckpoint) or row.phase != "planned"
           for row in new.values()):
        raise ValueError("replacement operation must be planned")
    classified = _classify_plan_bases(records, {k: v for k, v in observations.items() if k in old})
    previous = {row.path: row for row in classified}
    result = []
    for path in sorted(paths):
        prior = previous.get(path)
        requested = new.get(path)
        # Old paths must use their recorded base, not the proposal's choice
        # or a fresh observation of a recreated file.
        base = prior.base if prior is not None else observations.get(path)
        ready = requested is not None and _known_observation(base) and base == requested.before
        result.append(ReplacementPath(path, prior, requested, ready))
    return ReplacementPlan(pending, previous_heads, current_heads[0], tuple(result))
