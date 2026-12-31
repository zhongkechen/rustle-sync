# SPDX-License-Identifier: MPL-2.0
"""Bounded new-file installation in an already authenticated Windows parent.

This is not a daemon writer or a root-authorization mechanism. The caller
supplies the expected native parent identity and already verified file bytes.
Existing files are never replaced.
"""
import ctypes
from ctypes import wintypes
import errno
import os
from pathlib import Path

from .windows_identity import _enforce_policy, observe_handle

MAX_INSTALL = 2 * 1024 * 1024


def _leaf(name):
    # Deliberately narrow ordinary names; no device, stream or alias syntax.
    if (not isinstance(name, str) or not name or len(name) > 120
            or any(not (c.isascii() and (c.isalnum() or c in "._-")) for c in name)
            or name.startswith(".") or name.endswith(".")
            or name.split(".")[0].upper() in
            {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)),
             *(f"LPT{i}" for i in range(10))}):
        raise ValueError("Unsupported Windows install leaf")


def _kernel():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, args, result in (
        ("CreateFileW", [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                         wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE], wintypes.HANDLE),
        ("CloseHandle", [wintypes.HANDLE], wintypes.BOOL),
        ("GetFileInformationByHandleEx", [wintypes.HANDLE, ctypes.c_int,
                                           wintypes.LPVOID, wintypes.DWORD], wintypes.BOOL),
        ("GetFinalPathNameByHandleW", [wintypes.HANDLE, wintypes.LPWSTR,
                                      wintypes.DWORD, wintypes.DWORD], wintypes.DWORD),
        ("SetFileInformationByHandle", [wintypes.HANDLE, ctypes.c_int,
                                          wintypes.LPVOID, wintypes.DWORD], wintypes.BOOL),
    ):
        function = getattr(kernel, name)
        function.argtypes, function.restype = args, result
    return kernel


def _error():
    error = ctypes.WinError(ctypes.get_last_error())
    if error.winerror in (32, 33):
        return BlockingIOError(errno.EBUSY, "Windows installation is busy; retry later")
    return error


def _open(kernel, path, access, share, disposition, flags):
    handle = kernel.CreateFileW(str(path), access, share, None, disposition, flags, None)
    if handle == ctypes.c_void_p(-1).value:
        raise _error()
    return handle


def _parent_id(kernel, handle):
    class Tag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    class Identity(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("identifier", ctypes.c_ubyte * 16)]

    tag, identity = Tag(), Identity()
    if not kernel.GetFileInformationByHandleEx(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag)):
        raise _error()
    _enforce_policy(tag.attributes, tag.tag)
    if not tag.attributes & 0x10:
        raise OSError("Expected ordinary Windows destination directory")
    if not kernel.GetFileInformationByHandleEx(handle, 18, ctypes.byref(identity), ctypes.sizeof(identity)):
        raise _error()
    result = (identity.volume, bytes(identity.identifier))
    if not result[0] or not any(result[1]):
        raise OSError("Unknown Windows directory identity")
    return result


class WindowsInstallParent:
    def __init__(self, path):
        if os.name != "nt":
            raise OSError("Windows installation requires Windows")
        path = Path(path)
        if not path.is_absolute() or len(path.drive) != 2 or path.drive[1] != ":":
            raise ValueError("Expected ordinary local Windows drive path")
        self._kernel = _kernel()
        # Deny directory delete/rename; permit child operations during commit.
        self._handle = _open(self._kernel, path, 0xA0, 3, 3, 0x02300000)
        try:
            self.identity = _parent_id(self._kernel, self._handle)
            # A volume GUID path avoids dependence on later drive-letter mappings.
            buffer = ctypes.create_unicode_buffer(32768)
            size = self._kernel.GetFinalPathNameByHandleW(self._handle, buffer, len(buffer), 1)
            if not size or size >= len(buffer) or not buffer.value.startswith("\\\\?\\Volume{"):
                raise OSError("Destination must have a local volume GUID path")
            self._path = Path(buffer.value)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._handle is not None:
            self._kernel.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def install_verified(self, expected_parent, stage, destination, data):
        """Install at a previously absent name; sharing violations are pending.

        A caller may retry from verified bytes. No automatic retries; no
        existing destination or caller-owned staging name is ever replaced.
        """
        import msvcrt

        _leaf(stage)
        _leaf(destination)
        if (not stage.startswith("rustle-stage-") or stage.lower() == destination.lower()
                or type(data) is not bytes or len(data) > MAX_INSTALL):
            raise ValueError("Invalid bounded stage request")
        kernel = self._kernel
        if self._handle is None or expected_parent != self.identity:
            raise OSError("Windows destination identity changed")
        if _parent_id(kernel, self._handle) != expected_parent:
            raise OSError("Windows destination identity changed")
        reopened = _open(kernel, self._path, 0xA0, 3, 3, 0x02300000)
        try:
            if _parent_id(kernel, reopened) != expected_parent:
                raise OSError("Windows destination path changed")
        finally:
            kernel.CloseHandle(reopened)
        handle = _open(kernel, self._path / stage, 0xC0010000, 0, 1, 0x00300000)
        installed = False
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY | os.O_NOINHERIT)
        except BaseException:
            kernel.CloseHandle(handle)
            raise
        with os.fdopen(fd, "w+b", buffering=0) as file:
            try:
                if observe_handle(handle)[0] != expected_parent[0]:
                    raise OSError("Windows stage volume changed")
                if file.write(data) != len(data):
                    raise OSError("Incomplete Windows stage write")
                os.fsync(file.fileno())
                file.seek(0)
                if file.read(len(data) + 1) != data:
                    raise OSError("Windows stage verification failed")
                if _parent_id(kernel, self._handle) != expected_parent:
                    raise OSError("Windows destination identity changed")
                reopened = _open(kernel, self._path, 0xA0, 3, 3, 0x02300000)
                try:
                    if _parent_id(kernel, reopened) != expected_parent:
                        raise OSError("Windows destination path changed")
                finally:
                    kernel.CloseHandle(reopened)
                # Rename the still-exclusive stage handle into the still-pinned
                # directory. Native no-replace semantics are the final check.
                # Win32 FileRenameInfo with a relative root returned ERROR_INVALID_PARAMETER
                # on NTFS. Use its full volume GUID destination, never a drive alias.
                encoded = str(self._path / destination).encode("utf-16-le")

                class Rename(ctypes.Structure):
                    _fields_ = [("flags", wintypes.DWORD), ("root", wintypes.HANDLE),
                                ("length", wintypes.DWORD),
                                ("name", ctypes.c_ubyte * (len(encoded) + 2))]

                record = Rename(0, None, len(encoded))
                record.name[:len(encoded)] = encoded
                if not kernel.SetFileInformationByHandle(handle, 3, ctypes.byref(record), ctypes.sizeof(record)):
                    error = _error()
                    if isinstance(error, BlockingIOError):
                        raise error
                    raise OSError(f"Windows stage rename failed: {error}") from error
                installed = True
            finally:
                if not installed:
                    # Remove only our own handle; never unlink by mutable path.
                    delete = ctypes.c_ubyte(1)
                    if not kernel.SetFileInformationByHandle(handle, 4, ctypes.byref(delete), ctypes.sizeof(delete)):
                        raise _error()
