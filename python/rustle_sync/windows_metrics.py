# SPDX-License-Identifier: MPL-2.0

"""Native Windows process and capacity diagnostics, without optional dependencies.

Windows process I/O transfer counts include cached file, network and device traffic,
not only physical disk I/O. Each counter and capacity is in bytes.
"""

import ctypes
from functools import lru_cache
import os
import sys


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    def ticks(self):
        return (self.high << 32) | self.low


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "read_operations", "write_operations", "other_operations",
        "read_transfer", "write_transfer", "other_transfer",
    )]


@lru_cache(maxsize=1)
def _kernel32():
    if sys.platform != "win32":
        return None
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.argtypes = ()
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.GetProcessTimes.argtypes = (ctypes.c_void_p,) + (ctypes.POINTER(_FileTime),) * 4
        kernel.GetProcessTimes.restype = ctypes.c_int32
        kernel.GetProcessIoCounters.argtypes = (ctypes.c_void_p, ctypes.POINTER(_IoCounters))
        kernel.GetProcessIoCounters.restype = ctypes.c_int32
        kernel.GetDiskFreeSpaceExW.argtypes = (ctypes.c_wchar_p,) + (ctypes.POINTER(ctypes.c_uint64),) * 3
        kernel.GetDiskFreeSpaceExW.restype = ctypes.c_int32
        return kernel
    except (OSError, AttributeError):
        return None


def process_cpu_seconds():
    kernel = _kernel32()
    if kernel is None:
        return None
    creation, exit_time, kernel_time, user_time = (_FileTime() for _ in range(4))
    if kernel.GetProcessTimes(
        kernel.GetCurrentProcess(), ctypes.byref(creation), ctypes.byref(exit_time),
        ctypes.byref(kernel_time), ctypes.byref(user_time),
    ):
        return (kernel_time.ticks() + user_time.ticks()) / 10_000_000
    return None


def process_disk_io():
    kernel = _kernel32()
    if kernel is None:
        return None, None
    counters = _IoCounters()
    if kernel.GetProcessIoCounters(kernel.GetCurrentProcess(), ctypes.byref(counters)):
        return counters.read_transfer, counters.write_transfer
    return None, None


def disk_capacity(path):
    """Return (total, used, free) for the caller, or None if unavailable."""
    kernel = _kernel32()
    if kernel is None:
        return None
    path = os.fsdecode(path)
    if "\x00" in path or not os.path.isdir(path):
        return None
    free, total = ctypes.c_uint64(), ctypes.c_uint64()
    if kernel.GetDiskFreeSpaceExW(path, ctypes.byref(free), ctypes.byref(total), None):
        return total.value, max(0, total.value - free.value), free.value
    return None
