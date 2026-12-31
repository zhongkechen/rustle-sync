# SPDX-License-Identifier: MPL-2.0

"""Windows handle observations for a future v1 store, not authorization to scan."""

from contextlib import contextmanager

I64_MAX = (1 << 63) - 1
_EPOCH_TICKS = 116444736000000000


def _unix_ns(ticks):
    if type(ticks) is not int or not 0 <= ticks <= I64_MAX:
        raise ValueError("Invalid Windows file time")
    value = (ticks - _EPOCH_TICKS) * 100
    if not -(1 << 63) <= value <= I64_MAX:
        raise ValueError("Windows file time is outside v1 range")
    return value


def v1_stamp(volume, file_id, size, modified, changed):
    """Lossless projection only; unknown/unrepresentable IDs must not alias.

    FILE_ID_INFO's 16 bytes are interpreted little-endian by both implementations.
    Do not truncate to 64 bits, hash, substitute a drive number, or use creation
    time as a change timestamp. Reject values that the v1 signed integers
    cannot represent. A caller must keep the signed index unchanged on failure.
    """
    if type(file_id) is not bytes or len(file_id) != 16:
        raise ValueError("Invalid Windows file ID")
    inode = int.from_bytes(file_id, "little")
    if (type(volume) is not int or not 0 < volume <= I64_MAX
            or not 0 < inode <= I64_MAX
            or type(size) is not int or not 0 <= size <= I64_MAX):
        raise ValueError("Windows file observation is outside v1 range")
    return (volume, inode, size, _unix_ns(modified), _unix_ns(changed))


class ProviderSourceUnavailable(OSError):
    """Provider-managed content is deferred, never inferred to be deleted."""


def source_policy(attributes, tag):
    """Classify metadata only, for directories as well as individual files."""
    provider_attributes = 0x1000 | 0x40000 | 0x80000 | 0x100000 | 0x400000
    # OFFLINE, RECALL_ON_OPEN (also EA), PINNED, UNPINNED, RECALL_ON_DATA_ACCESS
    if attributes & provider_attributes or tag & ~0xF000 == 0x9000001A:
        return "provider-unavailable"
    if attributes & 0x400 or tag:
        return "unsupported-reparse"
    return "ordinary"


def _enforce_policy(attributes, tag):
    policy = source_policy(attributes, tag)
    if policy == "provider-unavailable":
        raise ProviderSourceUnavailable(
            "Windows provider-managed or offline source unavailable; retain existing data and index")
    if policy == "unsupported-reparse":
        raise OSError("Unsupported Windows reparse point")


def observe_file(file):
    """Query a pinned, non-reparse regular disk handle.

    Reject unstable observations; return exact raw fields for v1_stamp(). This is an
    observation only, not a path traversal or root identity proof. Do not use
    it alone to publish data, replace a file, or infer a deletion.
    """
    import msvcrt

    return observe_handle(msvcrt.get_osfhandle(file.fileno()))


def observe_handle(handle):
    """Query native metadata without opening the handle for file data."""
    import ctypes
    from ctypes import wintypes

    class FileBasicInfo(ctypes.Structure):
        _fields_ = [("created", ctypes.c_int64), ("accessed", ctypes.c_int64),
                    ("modified", ctypes.c_int64), ("changed", ctypes.c_int64),
                    ("attributes", wintypes.DWORD)]

    class FileStandardInfo(ctypes.Structure):
        _fields_ = [("allocation", ctypes.c_int64), ("size", ctypes.c_int64),
                    ("links", wintypes.DWORD), ("delete_pending", ctypes.c_ubyte),
                    ("directory", ctypes.c_ubyte)]

    class FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    class FileIdInfo(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("file_id", ctypes.c_ubyte * 16)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ]
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    if kernel.GetFileType(handle) != 1:
        raise OSError("Expected a regular Windows disk file")

    def query(kind, info_type):
        info = info_type()
        if not kernel.GetFileInformationByHandleEx(handle, kind, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        return info

    def read():
        tag = query(9, FileAttributeTagInfo)
        _enforce_policy(tag.attributes, tag.tag)
        basic = query(0, FileBasicInfo)
        _enforce_policy(basic.attributes, tag.tag)
        standard = query(1, FileStandardInfo)
        identity = query(18, FileIdInfo)
        if (basic.attributes & (0x10 | 0x400) or standard.directory
                or standard.delete_pending or standard.links == 0):
            raise OSError("Windows file observation is not a regular available non-reparse file")
        after = query(9, FileAttributeTagInfo)
        _enforce_policy(after.attributes, after.tag)
        return (identity.volume, bytes(identity.file_id), standard.size, basic.modified, basic.changed)

    first, second = read(), read()
    if first != second:
        raise OSError("Windows file changed while being observed")
    return first


def root_token(guid, volume, file_id):
    """Canonical lossless root observation, independent of its drive letter."""
    if (not isinstance(guid, str) or len(guid) != 36
            or any(c != "-" if i in (8, 13, 18, 23)
                   else c not in "0123456789abcdefABCDEF" for i, c in enumerate(guid))
            or guid == "00000000-0000-0000-0000-000000000000"
            or type(volume) is not int or not 0 < volume < 2**64
            or type(file_id) is not bytes or len(file_id) != 16 or file_id == bytes(16)):
        raise ValueError("Invalid Windows root identity")
    return f"{guid.lower()}:{volume:016x}:{file_id.hex()}"


def _directory_token(kernel, handle):
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [(name, ctypes.c_int64) for name in ("created", "accessed", "modified", "changed")] + [
            ("attributes", wintypes.DWORD)]

    class Standard(ctypes.Structure):
        _fields_ = [("allocation", ctypes.c_int64), ("size", ctypes.c_int64),
                    ("links", wintypes.DWORD), ("delete_pending", ctypes.c_ubyte),
                    ("directory", ctypes.c_ubyte)]

    class Tag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    class Id(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("file_id", ctypes.c_ubyte * 16)]

    def query(kind, cls):
        out = cls()
        if not kernel.GetFileInformationByHandleEx(handle, kind, ctypes.byref(out), ctypes.sizeof(out)):
            raise ctypes.WinError(ctypes.get_last_error())
        return out

    tag = query(9, Tag)
    _enforce_policy(tag.attributes, tag.tag)
    basic = query(0, Basic)
    _enforce_policy(basic.attributes, tag.tag)
    standard = query(1, Standard)
    if not basic.attributes & 0x10 or not standard.directory or standard.delete_pending or not standard.links:
        raise OSError("Expected available ordinary Windows directory")
    file_id = query(18, Id)
    fs_name = ctypes.create_unicode_buffer(32)
    if not kernel.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, fs_name, len(fs_name)):
        raise ctypes.WinError(ctypes.get_last_error())
    if fs_name.value != "NTFS":
        raise OSError("Expected local NTFS Windows volume")
    buffer = ctypes.create_unicode_buffer(32768)
    # VOLUME_NAME_GUID | FILE_NAME_OPENED: local volume only.
    count = kernel.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 9)
    if count == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    if count >= len(buffer):
        raise OSError("Windows root path exceeds native bound")
    if count < 49 or buffer[:11] != "\\\\?\\Volume{" or buffer[47] != "}" or buffer[48] != "\\":
        raise OSError("Expected local Windows volume GUID")
    after = query(9, Tag)
    _enforce_policy(after.attributes, after.tag)
    return root_token(buffer[11:47], file_id.volume, bytes(file_id.file_id))


@contextmanager
def open_root_handle(path, expected=None, access=0x81):
    """Pin the terminal directory and deny rename/delete until context exit.

    No ancestor traversal or registered .sync/ID verification is implied.
    Missing/replaced/unsupported roots are never authority to publish deletes.
    """
    import ctypes
    import os
    from ctypes import wintypes

    from pathlib import Path

    if not Path(path).is_absolute():
        raise OSError("Expected absolute Windows root path")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    kernel.GetVolumeInformationByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD]
    kernel.GetVolumeInformationByHandleW.restype = wintypes.BOOL
    kernel.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    kernel.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    # FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY (without enumeration),
    # because attribute-only opens do not enforce share restrictions.
    # Share read/write but not delete, BACKUP_SEMANTICS,
    # OPEN_REPARSE_POINT, OPEN_NO_RECALL. No content reads or writes.
    handle = kernel.CreateFileW(os.fspath(path), access | 0x81, 3, None, 3, 0x02300000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if kernel.GetFileType(handle) != 1:
            raise OSError("Expected Windows disk directory")
        first = _directory_token(kernel, handle)
        if first != _directory_token(kernel, handle):
            raise OSError("Windows root changed while being observed")
        if expected is not None and expected != first:
            raise OSError("Windows root identity changed; preserve existing state")
        yield handle, first
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def open_root(path, expected=None):
    """Pin a directory and yield its native identity only."""
    with open_root_handle(path, expected) as (_, token):
        yield token
