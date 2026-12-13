# SPDX-License-Identifier: MPL-2.0
"""Read-only leaf evidence for interrupted snapshot installation on Linux."""
from dataclasses import dataclass
from hashlib import sha256
import os
import stat

from .snapshot_history import reconcile_install_path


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


def reconcile_observed_path(*, phase, before, after, observed):
    """Unknown observations never match, even against unknown records."""
    return reconcile_install_path(
        phase=phase, proves_before=observed is not None and observed == before,
        proves_after=observed is not None and observed == after,
    )
