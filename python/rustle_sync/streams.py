# SPDX-License-Identifier: MPL-2.0

"""Match .sync/StreamsList rules and safely read/write POSIX extended attributes."""

import ctypes
import errno
from fnmatch import fnmatchcase
import os
import sys

from .filesystem import open_source, safe_name


MAX_XATTR = 65536
_XATTR_NOFOLLOW = 0x0001
_XATTR_CREATE = 0x0002
_NO_XATTR_ERRNOS = frozenset(
    code for code in (getattr(errno, "ENODATA", None), getattr(errno, "ENOATTR", 93)) if code is not None
)


class _OversizedXattr(Exception):
    """Raised internally when an extended attribute exceeds MAX_XATTR."""


def _darwin_xattr_libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.listxattr.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int)
    libc.listxattr.restype = ctypes.c_ssize_t
    libc.getxattr.argtypes = (
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
    )
    libc.getxattr.restype = ctypes.c_ssize_t
    libc.fgetxattr.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
    )
    libc.fgetxattr.restype = ctypes.c_ssize_t
    libc.setxattr.argtypes = (
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
    )
    libc.setxattr.restype = ctypes.c_int
    libc.removexattr.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int)
    libc.removexattr.restype = ctypes.c_int
    return libc


_DARWIN_LIBC = _darwin_xattr_libc() if sys.platform == "darwin" else None


def _raise_errno():
    code = ctypes.get_errno()
    raise OSError(code, os.strerror(code))


def _has_xattr():
    if _DARWIN_LIBC is not None:
        return True
    return all(hasattr(os, name) for name in ("listxattr", "getxattr", "setxattr", "removexattr"))


def _listxattr(target, *, follow_symlinks=True, max_size=None):
    if _DARWIN_LIBC is not None:
        raw_path = os.fsencode(target)
        options = 0 if follow_symlinks else _XATTR_NOFOLLOW
        for _ in range(3):
            size = _DARWIN_LIBC.listxattr(raw_path, None, 0, options)
            if size < 0:
                _raise_errno()
            if size == 0:
                return []
            if max_size is not None and size > max_size:
                raise _OversizedXattr(size)
            buf = ctypes.create_string_buffer(size)
            actual = _DARWIN_LIBC.listxattr(raw_path, buf, size, options)
            if actual < 0:
                if ctypes.get_errno() == errno.ERANGE:
                    continue
                _raise_errno()
            return [name for name in buf.raw[:actual].split(b"\0") if name]
        _raise_errno()
    if isinstance(target, int):
        names = [os.fsencode(name) for name in os.listxattr(target)]
    else:
        names = [os.fsencode(name) for name in os.listxattr(target, follow_symlinks=follow_symlinks)]
    if max_size is not None and sum(len(name) + 1 for name in names) > max_size:
        raise _OversizedXattr(sum(len(name) + 1 for name in names))
    return names


def _getxattr(target, attr_name, *, follow_symlinks=True, max_size=None):
    raw_name = os.fsencode(attr_name)
    if _DARWIN_LIBC is not None:
        if isinstance(target, int):
            for _ in range(3):
                size = _DARWIN_LIBC.fgetxattr(target, raw_name, None, 0, 0, 0)
                if size < 0:
                    _raise_errno()
                if size == 0:
                    return b""
                if max_size is not None and size > max_size:
                    raise _OversizedXattr(size)
                buf = ctypes.create_string_buffer(size)
                actual = _DARWIN_LIBC.fgetxattr(target, raw_name, buf, size, 0, 0)
                if actual < 0:
                    if ctypes.get_errno() == errno.ERANGE:
                        continue
                    _raise_errno()
                return buf.raw[:actual]
            _raise_errno()
        raw_path = os.fsencode(target)
        options = 0 if follow_symlinks else _XATTR_NOFOLLOW
        for _ in range(3):
            size = _DARWIN_LIBC.getxattr(raw_path, raw_name, None, 0, 0, options)
            if size < 0:
                _raise_errno()
            if size == 0:
                return b""
            if max_size is not None and size > max_size:
                raise _OversizedXattr(size)
            buf = ctypes.create_string_buffer(size)
            actual = _DARWIN_LIBC.getxattr(raw_path, raw_name, buf, size, 0, options)
            if actual < 0:
                if ctypes.get_errno() == errno.ERANGE:
                    continue
                _raise_errno()
            return buf.raw[:actual]
        _raise_errno()
    if isinstance(target, int):
        value = os.getxattr(target, raw_name)
    else:
        value = os.getxattr(target, raw_name, follow_symlinks=follow_symlinks)
    if max_size is not None and len(value) > max_size:
        raise _OversizedXattr(len(value))
    return value


def _setxattr(target, attr_name, value, *, flags=0, follow_symlinks=True):
    raw_name = os.fsencode(attr_name)
    if _DARWIN_LIBC is not None:
        raw_path = os.fsencode(target)
        options = flags | (0 if follow_symlinks else _XATTR_NOFOLLOW)
        if _DARWIN_LIBC.setxattr(raw_path, raw_name, value, len(value), 0, options) < 0:
            _raise_errno()
        return
    if isinstance(target, int):
        os.setxattr(target, raw_name, value, flags)
        return
    os.setxattr(target, raw_name, value, flags, follow_symlinks=follow_symlinks)


def _removexattr(target, attr_name, *, follow_symlinks=True):
    raw_name = os.fsencode(attr_name)
    if _DARWIN_LIBC is not None:
        raw_path = os.fsencode(target)
        options = 0 if follow_symlinks else _XATTR_NOFOLLOW
        if _DARWIN_LIBC.removexattr(raw_path, raw_name, options) < 0:
            _raise_errno()
        return
    if isinstance(target, int):
        os.removexattr(target, raw_name)
        return
    os.removexattr(target, raw_name, follow_symlinks=follow_symlinks)


class StreamRules:
    """Whitelist rules from a share's `.sync/StreamsList`."""

    def __init__(self, content=b""):
        rules = []
        content = content.removeprefix(b"\xef\xbb\xbf").partition(b"\0")[0]
        for line in content.replace(b"\r", b"\n").split(b"\n"):
            if line.startswith(b"#"):
                continue
            line = line.strip(b" \t")
            if not line:
                continue
            exclude = line.startswith(b"!")
            pattern = line[1:] if exclude else line
            if not pattern:
                continue
            escaped = pattern.replace(b"[", b"[[]")
            rules.append((escaped, exclude))
        self.rules = tuple(rules)

    @classmethod
    def read(cls, root):
        try:
            with open_source(root, (b".sync", b"StreamsList")) as source:
                content = source.read(65537)
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                raise
            return cls()
        except ValueError:
            return cls()
        if len(content) > 65536:
            raise ValueError(".sync/StreamsList exceeds 64 KiB")
        return cls(content)

    def __bool__(self):
        return bool(self.rules)

    def includes(self, attr_name):
        if not self.rules or not safe_name(attr_name):
            return False
        matched = False
        for pattern, exclude in self.rules:
            if fnmatchcase(attr_name, pattern):
                if exclude:
                    return False
                matched = True
        return matched


def _xattr_unsupported(error):
    return error.errno in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EPERM)


def list_xattrs(target, rules):
    """Return `{attr_bytes: value_bytes}` for whitelisted non-empty xattrs on `target`."""
    if not rules or not _has_xattr():
        return {}
    try:
        names = _listxattr(target, follow_symlinks=False, max_size=MAX_XATTR)
    except _OversizedXattr:
        return {}
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.EACCES) or _xattr_unsupported(error):
            return {}
        raise
    result = {}
    for name in names:
        raw_name = os.fsencode(name)
        if not rules.includes(raw_name):
            continue
        try:
            value = _getxattr(target, raw_name, follow_symlinks=False, max_size=MAX_XATTR)
        except _OversizedXattr:
            continue
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.EACCES) or error.errno in _NO_XATTR_ERRNOS or _xattr_unsupported(error):
                continue
            raise
        if value and len(value) <= MAX_XATTR:
            result[raw_name] = value
    return result


def read_xattr(target, attr_name):
    """Read a non-empty xattr value without following symlinks, or return None."""
    if not _has_xattr() or not safe_name(attr_name):
        return None
    try:
        value = _getxattr(target, attr_name, follow_symlinks=False, max_size=MAX_XATTR)
    except _OversizedXattr:
        return None
    except OSError as error:
        if error.errno == errno.ENOENT or error.errno in _NO_XATTR_ERRNOS or _xattr_unsupported(error):
            return None
        raise
    return value if value and len(value) <= MAX_XATTR else None


def confirms_xattr_absence(root, parent, attr_name):
    """Confirm an attribute is absent, not just unavailable for inspection."""
    if not _has_xattr() or not safe_name(attr_name):
        return False
    try:
        with open_source(root, parent) as file:
            try:
                return not _getxattr(file.fileno(), attr_name, max_size=MAX_XATTR)
            except _OversizedXattr:
                return False
            except OSError as error:
                return error.errno in _NO_XATTR_ERRNOS
    except (OSError, ValueError):
        # The file may have changed since the scan, or may not be readable.
        return False


def write_xattr(target, attr_name, value, *, create_only=False):
    """Set a non-empty xattr on `target` without following symlinks. Returns False if unsupported."""
    if not _has_xattr() or not safe_name(attr_name) or not value or len(value) > MAX_XATTR:
        return False
    try:
        if create_only:
            flags = _XATTR_CREATE if _DARWIN_LIBC is not None else os.XATTR_CREATE
        else:
            flags = 0
        _setxattr(target, attr_name, value, flags=flags, follow_symlinks=False)
        return True
    except OSError as error:
        if (create_only and error.errno == errno.EEXIST) or _xattr_unsupported(error):
            return False
        raise


def remove_xattr(target, attr_name):
    """Remove an xattr from `target` without following symlinks. Returns True if removed."""
    if not _has_xattr() or not safe_name(attr_name):
        return False
    try:
        _removexattr(target, attr_name, follow_symlinks=False)
        return True
    except OSError as error:
        if error.errno == errno.ENOENT or error.errno in _NO_XATTR_ERRNOS or _xattr_unsupported(error):
            return False
        raise
