# SPDX-License-Identifier: MPL-2.0

"""Machine-wide Windows fixture port reservations, without filesystem aliases."""

import ctypes
from ctypes import wintypes
from threading import Lock

# Only imported on Windows. The default, non-inheritable security descriptor
# belongs to the current runner account. A mutex owned by another account or
# a different kernel object with the same name is treated as unavailable.
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.CreateMutexExW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_kernel.CreateMutexExW.restype = wintypes.HANDLE
_kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel.WaitForSingleObject.restype = wintypes.DWORD
_kernel.ReleaseMutex.argtypes = [wintypes.HANDLE]
_kernel.ReleaseMutex.restype = wintypes.BOOL
_kernel.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel.CloseHandle.restype = wintypes.BOOL

_SYNCHRONIZE = 0x00100000
_MUTEX_MODIFY_STATE = 0x00000001
_WAIT_OBJECT_0 = 0
_WAIT_ABANDONED = 0x80
_WAIT_TIMEOUT = 0x102
_lock = Lock()
_local_ports = set()


def acquire_port_lease(stack, port):
    """Acquire once per process; the kernel releases ownership on crash."""
    if not 1 <= port <= 65535:
        raise ValueError("Invalid fixture port")
    # The namespace spans login sessions on a single machine, as does TCP.
    # Unlike a file in TEMP, it is independent of the checkout and user temp
    # directory. This is cooperative test coordination, not a listener.
    with _lock:
        if port in _local_ports:
            return False
        handle = _kernel.CreateMutexExW(None, f"Global\\RustleSync.E2E.Port.{port}", 0,
                                        _SYNCHRONIZE | _MUTEX_MODIFY_STATE)
        if not handle:
            code = ctypes.get_last_error()
            if code in (5, 6):  # access denied or existing non-mutex name
                return False
            raise ctypes.WinError(code)
        ready = _kernel.WaitForSingleObject(handle, 0)
        if ready not in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
            code = ctypes.get_last_error()
            _kernel.CloseHandle(handle)
            if ready == _WAIT_TIMEOUT:
                return False
            raise ctypes.WinError(code)
        _local_ports.add(port)

    def release():
        # The case's ExitStack runs on the acquiring worker thread.
        with _lock:
            try:
                if not _kernel.ReleaseMutex(handle):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                _kernel.CloseHandle(handle)
                _local_ports.remove(port)

    stack.callback(release)
    return True
