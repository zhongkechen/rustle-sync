# SPDX-License-Identifier: MPL-2.0
"""Proposed, inactive opt-in mapping for user-owned NTFS named data streams.

Names are bytes in the existing protocol. The strict ASCII subset below is
reversible and does not synthesize ordinary paths or Windows stream syntax.
"""

NATIVE_PREFIX = b"rustle.user."
WIRE_PREFIX = b"user.rustle.ntfs."
MAX_SUFFIX = 96
MAX_STREAM_VALUE = 65536


def _suffix(name, prefix):
    if not isinstance(name, bytes) or not name.startswith(prefix):
        return None
    suffix = name[len(prefix):]
    alpha_numeric = b"abcdefghijklmnopqrstuvwxyz0123456789"
    if (not 1 <= len(suffix) <= MAX_SUFFIX
            or suffix[0] not in alpha_numeric or suffix[-1] not in alpha_numeric
            or any(byte not in alpha_numeric + b"._-" for byte in suffix)):
        return None
    return suffix


def stream_to_attribute(name):
    """Convert one canonical NTFS stream name, excluding the colon/type."""
    suffix = _suffix(name, NATIVE_PREFIX)
    return WIRE_PREFIX + suffix if suffix is not None else None


def attribute_to_stream(name):
    """Convert one selected wire attribute; never return a complete path."""
    suffix = _suffix(name, WIRE_PREFIX)
    return NATIVE_PREFIX + suffix if suffix is not None else None


def stream_record_to_attribute(record):
    """Validate one exact FindFirstStreamW/FindNextStreamW name record."""
    if not isinstance(record, bytes) or not record.startswith(b":") or not record.endswith(b":$DATA"):
        return None
    return stream_to_attribute(record[1:-len(b":$DATA")])


def transferable_size(size):
    """The existing nonempty xattr value limit; False never implies absence."""
    return type(size) is int and 1 <= size <= MAX_STREAM_VALUE


class NativeStreams:
    """Bounded native metadata helpers for an authorized, pinned NTFS file.

    Not a daemon entry point. The caller must independently validate the share
    root, authorization and signed metadata. Writes/removals are only for
    privately owned staging files with no concurrent writers; on any failure
    discard the stage, not the original destination.
    """

    _FLAGS = 0x02300000  # BACKUP_SEMANTICS | OPEN_REPARSE_POINT | OPEN_NO_RECALL
    _UNAVAILABLE = 0x400 | 0x1000 | 0x40000 | 0x80000 | 0x100000 | 0x400000
    _MAX_ENUM = 1024 * 1024

    def __init__(self, path, expected=None):
        import os
        if os.name != "nt":
            raise OSError("Native NTFS metadata is unsupported on this platform")
        import ctypes
        from ctypes import wintypes as w
        from pathlib import Path
        self._ct = ctypes
        self._kernel = kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        for name, args, result in (
            ("CreateFileW", (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE), w.HANDLE),
            ("CloseHandle", (w.HANDLE,), w.BOOL),
            ("GetFileType", (w.HANDLE,), w.DWORD),
            ("GetFileInformationByHandleEx", (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD), w.BOOL),
            ("GetVolumeInformationByHandleW", (w.HANDLE, w.LPWSTR, w.DWORD, w.LPVOID, w.LPVOID,
                                               ctypes.POINTER(w.DWORD), w.LPWSTR, w.DWORD), w.BOOL),
            ("ReadFile", (w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID), w.BOOL),
            ("WriteFile", (w.HANDLE, w.LPCVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID), w.BOOL),
            ("SetEndOfFile", (w.HANDLE,), w.BOOL),
            ("FlushFileBuffers", (w.HANDLE,), w.BOOL),
            ("SetFileInformationByHandle", (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD), w.BOOL),
        ):
            fn = getattr(kernel, name)
            fn.argtypes = args
            fn.restype = result
        self._handles = []
        self._path = Path(path)
        p = self._path
        if (len(p.drive) != 2 or p.drive[1] != ":" or not p.drive[0].isascii()
                or not p.drive[0].isalpha() or p.root != "\\" or not p.name):
            raise self._invalid()
        for part in p.parts[1:]:
            if (part in (".", "..") or part.endswith((" ", "."))
                    or any(ord(c) < 32 or c in ':*?"<>|' for c in part)):
                raise self._invalid()
        try:
            for parent in reversed(p.parents):
                handle = self._pin(str(parent), True)
                self._handles.append(handle)
                self._identity(handle, True)
            self._parent = self._handles[-1]
            self._base = self._pin(str(p), False)
            self._handles.append(self._base)
            filesystem = ctypes.create_unicode_buffer(32)
            flags = w.DWORD()
            self._check(kernel.GetVolumeInformationByHandleW(
                self._base, None, 0, None, None, ctypes.byref(flags), filesystem, len(filesystem)))
            if filesystem.value != "NTFS" or not flags.value & 0x40000:
                raise self._invalid()
            self.identity = (self._identity(self._parent, True), self._identity(self._base, False))
            if expected is not None and expected != self.identity:
                raise self._invalid()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _invalid():
        return OSError("Unavailable or changed NTFS metadata")

    def _check(self, result):
        if not result:
            raise self._ct.WinError(self._ct.get_last_error())

    def _open(self, path, access, share, disposition):
        handle = self._kernel.CreateFileW(path, access, share, None, disposition, self._FLAGS, None)
        if handle == self._ct.c_void_p(-1).value:
            raise self._ct.WinError(self._ct.get_last_error())
        return handle

    def _pin(self, path, directory):
        meta = self._open(path, 0x80, 3, 3)
        try:
            observed = self._identity(meta, directory)
            handle = self._open(path, 0x81, 1, 3)
            try:
                if self._identity(handle, directory) != observed:
                    raise self._invalid()
            except BaseException:
                self._kernel.CloseHandle(handle)
                raise
            return handle
        finally:
            self._kernel.CloseHandle(meta)

    def _query(self, handle, kind, length):
        buf = self._ct.create_string_buffer(length)
        self._check(self._kernel.GetFileInformationByHandleEx(handle, kind, buf, length))
        return buf.raw

    def _identity(self, handle, directory):
        import struct
        if self._kernel.GetFileType(handle) != 1:
            raise self._invalid()
        attrs, tag = struct.unpack("<II", self._query(handle, 9, 8))
        if attrs & self._UNAVAILABLE or tag or bool(attrs & 0x10) != directory:
            raise self._invalid()
        standard = self._query(handle, 1, 24)
        if standard[20] or bool(standard[21]) != directory or standard[16:20] == bytes(4):
            raise self._invalid()
        identity = self._query(handle, 18, 24)
        if identity[:8] == bytes(8) or identity[8:] == bytes(16):
            raise self._invalid()
        return identity

    def _recheck(self):
        if (not self._handles or
                (self._identity(self._parent, True), self._identity(self._base, False)) != self.identity):
            raise self._invalid()

    def _single_link(self):
        if self._query(self._base, 1, 24)[16:20] != b"\x01\x00\x00\x00":
            raise self._invalid()

    def _stream_path(self, attribute):
        name = attribute_to_stream(attribute)
        if name is None:
            raise self._invalid()
        return str(self._path) + ":" + name.decode("ascii") + ":$DATA"

    def close(self):
        for handle in reversed(self._handles):
            self._kernel.CloseHandle(handle)
        self._handles.clear()

    def __enter__(self):
        self._recheck()
        return self

    def __exit__(self, *_):
        self.close()

    def list(self):
        """Complete bounded observation; invalid owned streams are not absence."""
        import struct
        self._recheck()
        buf = self._query(self._base, 7, self._MAX_ENUM)  # FileStreamInfo
        result = {}
        offset = 0
        while True:
            if offset + 24 > len(buf):
                raise self._invalid()
            next_offset, length, size, _allocation = struct.unpack_from("<IIQQ", buf, offset)
            if length == 0 or length % 2 or offset + 24 + length > len(buf):
                raise self._invalid()
            try:
                name = buf[offset + 24:offset + 24 + length].decode("utf-16-le").encode("ascii")
            except UnicodeError:
                name = b""
            attr = stream_record_to_attribute(name)
            if attr is not None:
                if not transferable_size(size) or attr in result:
                    raise self._invalid()
                result[attr] = size
            elif stream_record_to_attribute(name.lower().replace(b":$data", b":$DATA")) is not None:
                raise self._invalid()
            if not next_offset:
                break
            if next_offset < 24 + length or next_offset % 8 or offset + next_offset > len(buf):
                raise self._invalid()
            offset += next_offset
        self._recheck()
        return result

    def read(self, attribute):
        """None is returned only after a complete successful enumeration."""
        from ctypes import wintypes
        path = self._stream_path(attribute)
        size = self.list().get(attribute)
        if size is None:
            return None
        handle = self._open(path, 0x80000000, 1, 3)  # GENERIC_READ, FILE_SHARE_READ
        try:
            if self._identity(handle, False) != self.identity[1] or self.list().get(attribute) != size:
                raise self._invalid()
            buffer = self._ct.create_string_buffer(size + 1)
            count = wintypes.DWORD()
            self._check(self._kernel.ReadFile(handle, buffer, len(buffer), self._ct.byref(count), None))
            if count.value != size or self.list().get(attribute) != size:
                raise self._invalid()
            return buffer.raw[:size]
        finally:
            self._kernel.CloseHandle(handle)

    def write_staged(self, attribute, value):
        from ctypes import wintypes
        if type(value) is not bytes or not transferable_size(len(value)):
            raise self._invalid()
        self._single_link()
        path = self._stream_path(attribute)
        existing = attribute in self.list()
        # CREATE_NEW for absence prevents opening an existing case alias.
        handle = self._open(path, 0x40000000, 0, 3 if existing else 1)
        try:
            if self._identity(handle, False) != self.identity[1] or (existing and attribute not in self.list()):
                raise self._invalid()
            count = wintypes.DWORD()
            self._check(self._kernel.WriteFile(handle, value, len(value), self._ct.byref(count), None))
            if count.value != len(value):
                raise self._invalid()
            self._check(self._kernel.SetEndOfFile(handle))
            self._check(self._kernel.FlushFileBuffers(handle))
        finally:
            self._kernel.CloseHandle(handle)
        if self.read(attribute) != value:
            raise self._invalid()

    def remove_staged(self, attribute):
        self._single_link()
        path = self._stream_path(attribute)
        if attribute not in self.list():
            return False
        handle = self._open(path, 0x10080, 0, 3)  # DELETE | FILE_READ_ATTRIBUTES
        try:
            if self._identity(handle, False) != self.identity[1] or attribute not in self.list():
                raise self._invalid()
            delete = self._ct.c_int(1)
            self._check(self._kernel.SetFileInformationByHandle(
                handle, 4, self._ct.byref(delete), self._ct.sizeof(delete)))
        finally:
            self._kernel.CloseHandle(handle)
        if attribute in self.list():
            raise self._invalid()
        return True
