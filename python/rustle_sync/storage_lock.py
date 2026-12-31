# SPDX-License-Identifier: MPL-2.0

"""Mutually exclusive ownership of the daemon's existing v1 lock file."""

import os
from pathlib import Path
import stat


def lock_storage(directory):
    """Return the open lock file; ownership lasts until it is closed.

    The caller must establish a private storage directory first. Never remove
    or truncate daemon.lock: all processes need to lock the same file object.
    """
    path = Path(directory) / "daemon.lock"
    if os.name == "nt":
        return _lock_windows(path)

    import errno
    import fcntl

    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Expected a regular daemon.lock file")
        file = os.fdopen(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return file
    except OSError as error:
        file.close()
        if error.errno in (errno.EACCES, errno.EAGAIN):
            raise RuntimeError("The storage directory is already in use") from None
        raise


def _lock_windows(path):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class Overlapped(ctypes.Structure):
        # OVERLAPPED's offset union is two DWORDs for a file operation.
        _fields_ = [("internal", ctypes.c_size_t), ("internal_high", ctypes.c_size_t),
                    ("offset", wintypes.DWORD), ("offset_high", wintypes.DWORD),
                    ("event", wintypes.HANDLE)]

    class AttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ]
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    kernel.LockFileEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(Overlapped)]
    kernel.LockFileEx.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    # GENERIC_READ | GENERIC_WRITE, share read/write but not deletion,
    # OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT. A handle cannot be silently
    # redirected through a final symlink, and a lock holder prevents rename
    # or removal while another process opens the same file for contention.
    handle = kernel.CreateFileW(os.fspath(path.absolute()), 0xC0000000, 3, None, 4, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = AttributeTagInfo()
        # FileAttributeTagInfo = 9. Reject directory or any reparse tag.
        if not kernel.GetFileInformationByHandleEx(handle, 9, ctypes.byref(attributes),
                                                   ctypes.sizeof(attributes)):
            raise ctypes.WinError(ctypes.get_last_error())
        if kernel.GetFileType(handle) != 1 or attributes.attributes & (0x10 | 0x400):
            raise OSError("Expected a regular non-reparse daemon.lock file")
        # Full 64-bit range starting at zero, nonblocking/exclusive; exactly
        # the same range and flags as Rust's File::try_lock and fs2 on Windows.
        position = Overlapped()
        if not kernel.LockFileEx(handle, 3, 0, 0xFFFFFFFF, 0xFFFFFFFF, ctypes.byref(position)):
            error = ctypes.get_last_error()
            if error == 33:  # ERROR_LOCK_VIOLATION
                raise RuntimeError("The storage directory is already in use")
            raise ctypes.WinError(error)
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY | os.O_NOINHERIT)
        handle = None  # Ownership has moved to the descriptor.
        try:
            return os.fdopen(fd, "r+b")
        except BaseException:
            os.close(fd)
            raise
    finally:
        if handle is not None:
            kernel.CloseHandle(handle)
