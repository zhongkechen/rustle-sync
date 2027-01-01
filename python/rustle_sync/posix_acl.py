# SPDX-License-Identifier: MPL-2.0

"""POSIX ownership and permission records for signed file and directory metadata."""

import os

_POSIX_ACL_AVAILABLE = os.name == "posix"
if _POSIX_ACL_AVAILABLE:
    import grp
    import pwd


def _require_posix_acl():
    if not _POSIX_ACL_AVAILABLE:
        raise NotImplementedError("POSIX ownership synchronization is not supported on this platform")


def _account_name(lookup, identifier):
    try:
        name = lookup(identifier)[0]
        # Avoid publishing a lossy name that may identify another account.
        return name.encode("utf-8") if "\ufffd" not in name else b""
    except (KeyError, OSError, UnicodeError, OverflowError):
        return b""


def publication_acl(status, mode):
    if not mode:
        return None
    _require_posix_acl()
    user = _account_name(pwd.getpwuid, status.st_uid)
    group = _account_name(grp.getgrgid, status.st_gid)
    # Numeric mapping preserves both name keys even when lookup fails.
    if mode == 2 and not (user and group):
        return None
    return {b"type": 0, b"perm": status.st_mode & 0o777,
            b"uid": status.st_uid, b"gid": status.st_gid, b"un": user, b"gn": group}


def _local_id(lookup, name):
    if not isinstance(name, bytes) or not name or b"\0" in name:
        raise ValueError("Invalid POSIX account name")
    try:
        text = name.decode("utf-8")
        if "\ufffd" in text:
            raise ValueError("Invalid POSIX account name")
        return lookup(text)[2]
    except KeyError:
        raise ValueError("Unknown local POSIX account") from None


def _number(value, limit):
    if type(value) is not int or not 0 <= value < limit:
        raise ValueError("Invalid POSIX ACL value")
    return value


def resolve_acl(main, mode):
    """Select one POSIX record. A name lookup must never fall back to a peer's numeric ID."""
    if mode == 0 or b"acl" not in main:
        return None
    records = main[b"acl"]
    if not isinstance(records, list):
        raise ValueError("Invalid ACL list")
    result = None
    for item in records:
        if not isinstance(item, dict) or type(item.get(b"type")) is not int:
            raise ValueError("Invalid ACL record")
        if item[b"type"] != 0:
            continue
        if result is not None:
            raise ValueError("Duplicate POSIX ACL")
        # -1 is the fchown sentinel for leaving an ID unchanged.
        _number(item.get(b"perm"), 0o1000)
        uid, gid = _number(item.get(b"uid"), 0xFFFFFFFF), _number(item.get(b"gid"), 0xFFFFFFFF)
        user, group = item.get(b"un"), item.get(b"gn")
        if any(not isinstance(name, bytes) or b"\0" in name for name in (user, group)):
            raise ValueError("Invalid POSIX account name")
        _require_posix_acl()
        if mode == 2:
            uid = _local_id(pwd.getpwnam, user)
            gid = _local_id(grp.getgrnam, group)
        elif mode != 1:
            raise ValueError("Invalid POSIX ACL mode")
        result = (_number(uid, 0xFFFFFFFF), _number(gid, 0xFFFFFFFF))
    return result


def apply_owner(fd, acl):
    _require_posix_acl()
    uid, gid = acl
    status = os.fstat(fd)
    if (status.st_uid, status.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid)
