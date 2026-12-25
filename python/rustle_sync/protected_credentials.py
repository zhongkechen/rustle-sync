# SPDX-License-Identifier: MPL-2.0
"""Private-file credential source and offline envelope maintenance."""

import fcntl
from hmac import compare_digest
import os
from pathlib import Path
import stat
import tempfile

from .volume_key import VolumeKey

_HEADER_LIMIT = 148


def _read_private(path: Path, size: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_nlink != 1:
            raise ValueError("Expected a private regular file with no other hard links")
        return handle.read(size + 1)


def credential(volume: Path, path: Path) -> bytes:
    """Read raw 32 bytes from a private regular file outside the volume."""
    volume = volume.resolve(strict=True)
    path = path.parent.resolve(strict=True) / path.name
    if path.is_relative_to(volume):
        raise ValueError("Unlock credentials must be outside the volume")
    data = _read_private(path, 32)
    if len(data) != 32:
        raise ValueError("Invalid unlock credential length")
    return data


def rotate(volume: Path, old: bytes, primary: bytes, recovery: bytes | None, *, old_is_recovery=False):
    """Verify, fsync, and atomically replace a stopped volume's key envelope.

    Rotating credentials never changes the volume key. Callers must retain
    both old and new credentials if any error occurs after the atomic rename.
    Existing recovery slots cannot be silently removed.
    """
    volume = volume.resolve(strict=True)
    guard_fd = os.open(volume / "daemon.lock",
                       os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(guard_fd, "a+b") as guard:
        if not stat.S_ISREG(os.fstat(guard.fileno()).st_mode):
            raise ValueError("Invalid daemon lock file")
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        header = volume / "volume.key"
        current = _read_private(header, _HEADER_LIMIT)
        key = VolumeKey.unlock(current, old, recovery=old_is_recovery)
        if current[9] == 2 and recovery is None:
            raise ValueError("A replacement recovery credential is required")
        updated = key.wrap(primary, recovery)
        creds = ((primary, False),) if recovery is None else ((primary, False), (recovery, True))
        for secret, slot in creds:
            test = VolumeKey.unlock(updated, secret, recovery=slot)
            if not compare_digest(test.secret, key.secret):
                raise ValueError("Replacement envelope verification failed")
        fd, tmp = tempfile.mkstemp(prefix=".volume-key-", dir=volume)
        try:
            with os.fdopen(fd, "wb") as target:
                target.write(updated)
                target.flush()
                os.fsync(target.fileno())
            os.replace(tmp, header)
            dfd = os.open(volume, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            Path(tmp).unlink(missing_ok=True)
