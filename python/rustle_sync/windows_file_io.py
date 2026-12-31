# SPDX-License-Identifier: MPL-2.0

"""Read-only, bounded Windows piece source for an already trusted parent.

Not a live daemon path traversal or authorization API. The future caller must
validate parent/root identity, authorization and signed hashes separately.
"""

import errno
import os
from pathlib import Path
from threading import Lock

from .windows_identity import observe_file, observe_handle

MAX_PIECE = 2 * 1024 * 1024


def _busy_error(error):
    if getattr(error, "winerror", None) in (32, 33):
        return BlockingIOError(errno.EBUSY, "Windows source file is busy")
    return error


def _open_source(path):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    name = os.fspath(Path(path).absolute())
    if "\0" in name:
        raise ValueError("NUL in Windows source path")
    # Metadata-only FILE_READ_ATTRIBUTES, OPEN_EXISTING, no recall or final
    # reparse traversal. BACKUP_SEMANTICS lets us reject directory metadata.
    # Request data access only after this entry's policy is checked.
    flags = 0x00100000 | 0x00200000
    metadata = kernel.CreateFileW(name, 0x80, 1, None, 3, flags | 0x02000000, None)
    if metadata == ctypes.c_void_p(-1).value:
        raise _busy_error(ctypes.WinError(ctypes.get_last_error()))
    handle = None
    try:
        before = observe_handle(metadata)
        # ReOpenFile rejects the safety flags on native NTFS. Reopen the
        # trusted-parent path, preserving no-recall/reparse and source sharing.
        # Verify both policy and full observation before any content read.
        reopened = kernel.CreateFileW(name, 0x80000000, 1, None, 3, flags, None)
        if reopened == ctypes.c_void_p(-1).value:
            raise _busy_error(ctypes.WinError(ctypes.get_last_error()))
        handle = reopened
        if observe_handle(handle) != before:
            raise OSError("Windows source changed while opening")
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        handle = None
        try:
            return os.fdopen(fd, "rb", buffering=0)
        except BaseException:
            os.close(fd)
            raise
    except OSError as error:
        busy = _busy_error(error)
        if busy is not error:
            raise busy from error
        raise
    finally:
        kernel.CloseHandle(metadata)
        if handle is not None:
            kernel.CloseHandle(handle)


class WindowsFileSource:
    """A private regular-file handle with a pinned native observation.

    File operations use a private descriptor and a mutex around seek/read,
    so no caller can interleave a mutable file position. The OS denies
    sharing with write/delete handles for the lifetime of this source.
    """

    def __init__(self, path):
        if os.name != "nt":
            raise OSError("Windows file source requires Windows")
        self._file = _open_source(path)
        self._lock = Lock()
        try:
            self._observation = observe_file(self._file)
        except BaseException:
            self._file.close()
            raise

    @property
    def observation(self):
        return self._observation

    def read_exact_at(self, offset, length):
        if (type(offset) is not int or type(length) is not int or offset < 0
                or not 1 <= length <= MAX_PIECE or offset + length > self.observation[2]):
            raise ValueError("Invalid piece range")
        with self._lock:
            try:
                if observe_file(self._file) != self.observation:
                    raise OSError("Windows source changed before reading")
                data = self._read_exact(offset, length)
                if observe_file(self._file) != self.observation:
                    raise OSError("Windows source changed during reading")
                return data
            except OSError as error:
                busy = _busy_error(error)
                if busy is not error:
                    raise busy from error
                raise

    def _read_exact(self, offset, length):
        # Preserve the native Win32 error number. A CRT read may reduce a
        # sharing/byte-lock violation to an ambiguous errno EACCES.
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_int64,
                                           ctypes.POINTER(ctypes.c_int64), wintypes.DWORD]
        kernel.SetFilePointerEx.restype = wintypes.BOOL
        kernel.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                                    ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        kernel.ReadFile.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(self._file.fileno())
        if not kernel.SetFilePointerEx(handle, offset, None, 0):  # FILE_BEGIN
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(length)
        total = 0
        while total < length:
            if observe_file(self._file) != self.observation:
                raise OSError("Windows source changed before reading")
            received = wintypes.DWORD()
            if not kernel.ReadFile(handle, ctypes.byref(buffer, total), length - total,
                                   ctypes.byref(received), None):
                raise ctypes.WinError(ctypes.get_last_error())
            if not received.value:
                raise OSError("Incomplete piece from Windows source")
            total += received.value
        return buffer.raw

    def close(self):
        with self._lock:
            self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
