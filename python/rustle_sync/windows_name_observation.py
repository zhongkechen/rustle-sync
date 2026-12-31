# SPDX-License-Identifier: MPL-2.0

"""Read-only ordinary-directory observation; no normalization or case folding.

A missing exact spelling is not evidence of deletion. This does not authorize
writes or prove containment through intermediate ancestors.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import sys


@dataclass(frozen=True)
class DirectoryNames:
    case_sensitive: bool
    names: tuple[bytes, ...]

    def contains_exact(self, signed_name: bytes) -> bool:
        return signed_name in self.names


def observe(directory: Path) -> DirectoryNames:
    if sys.platform != "win32":
        raise NotImplementedError("native Windows directory observation")
    import ctypes
    from ctypes import wintypes

    # Internal native path only; not a wire-name or user-input path codec.
    path = os.path.abspath(directory)
    if not path.startswith("\\\\?\\"):
        if path.startswith("\\\\"):
            path = "\\\\?\\UNC\\" + path[2:]
        else:
            path = "\\\\?\\" + path

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    query = kernel.GetFileInformationByHandleEx
    query.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    query.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL

    class AttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    # Same flags as Rust: read attributes; read/write sharing but no delete;
    # OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
    handle = create(path, 0x80, 3, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = AttributeTagInfo()
        if not query(handle, 9, ctypes.byref(attrs), ctypes.sizeof(attrs)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not attrs.attributes & 0x10 or attrs.attributes & 0x400:
            raise ValueError("not an ordinary directory")
        flags = wintypes.DWORD()
        if not query(handle, 23, ctypes.byref(flags), ctypes.sizeof(flags)):
            raise ctypes.WinError(ctypes.get_last_error())
        if flags.value & ~1:
            raise ValueError("unknown case-sensitivity flags")
        with os.scandir(path) as entries:
            # Strict UTF-8: a malformed native name invalidates the observation.
            names = tuple(sorted(entry.name.encode("utf-8") for entry in entries))
        return DirectoryNames(flags.value == 1, names)
    finally:
        close(handle)
