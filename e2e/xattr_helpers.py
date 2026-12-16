# SPDX-License-Identifier: MPL-2.0

"""Cross-platform (Linux and macOS) extended attribute helpers for E2E tests."""

import ctypes
import errno
import os
import sys


_XATTR_NOFOLLOW = 0x0001


def _darwin_libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.listxattr.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int)
    libc.listxattr.restype = ctypes.c_ssize_t
    libc.getxattr.argtypes = (
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
    )
    libc.getxattr.restype = ctypes.c_ssize_t
    libc.setxattr.argtypes = (
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
    )
    libc.setxattr.restype = ctypes.c_int
    libc.removexattr.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int)
    libc.removexattr.restype = ctypes.c_int
    return libc


_DARWIN_LIBC = _darwin_libc() if sys.platform == "darwin" else None


def _raise_errno():
    code = ctypes.get_errno()
    raise OSError(code, os.strerror(code))


def listxattr(path, *, follow_symlinks=True):
    if _DARWIN_LIBC is None:
        return os.listxattr(path, follow_symlinks=follow_symlinks)
    raw = os.fsencode(path)
    options = 0 if follow_symlinks else _XATTR_NOFOLLOW
    for _ in range(3):
        size = _DARWIN_LIBC.listxattr(raw, None, 0, options)
        if size < 0:
            _raise_errno()
        if size == 0:
            return []
        buf = ctypes.create_string_buffer(size)
        actual = _DARWIN_LIBC.listxattr(raw, buf, size, options)
        if actual < 0:
            if ctypes.get_errno() == errno.ERANGE:
                continue
            _raise_errno()
        return [os.fsdecode(part) for part in buf.raw[:actual].split(b"\0") if part]
    _raise_errno()


def getxattr(path, name, *, follow_symlinks=True):
    if _DARWIN_LIBC is None:
        return os.getxattr(path, name, follow_symlinks=follow_symlinks)
    raw = os.fsencode(path)
    attr = os.fsencode(name)
    options = 0 if follow_symlinks else _XATTR_NOFOLLOW
    for _ in range(3):
        size = _DARWIN_LIBC.getxattr(raw, attr, None, 0, 0, options)
        if size < 0:
            _raise_errno()
        if size == 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        actual = _DARWIN_LIBC.getxattr(raw, attr, buf, size, 0, options)
        if actual < 0:
            if ctypes.get_errno() == errno.ERANGE:
                continue
            _raise_errno()
        return buf.raw[:actual]
    _raise_errno()


def setxattr(path, name, value, *, follow_symlinks=True):
    if _DARWIN_LIBC is None:
        os.setxattr(path, name, value, follow_symlinks=follow_symlinks)
        return
    raw = os.fsencode(path)
    attr = os.fsencode(name)
    options = 0 if follow_symlinks else _XATTR_NOFOLLOW
    if _DARWIN_LIBC.setxattr(raw, attr, value, len(value), 0, options) < 0:
        _raise_errno()


def removexattr(path, name, *, follow_symlinks=True):
    if _DARWIN_LIBC is None:
        os.removexattr(path, name, follow_symlinks=follow_symlinks)
        return
    raw = os.fsencode(path)
    attr = os.fsencode(name)
    options = 0 if follow_symlinks else _XATTR_NOFOLLOW
    if _DARWIN_LIBC.removexattr(raw, attr, options) < 0:
        _raise_errno()
