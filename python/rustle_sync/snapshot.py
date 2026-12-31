# SPDX-License-Identifier: MPL-2.0

"""Read-only SQLite access to a quiescent stopped snapshot, without daemon imports."""

import ntpath
import os
from pathlib import Path
import re
import sqlite3
import stat


def _validate_windows_spelling(raw):
    drive, tail = ntpath.splitdrive(raw)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith(("\\", "/")):
        raise ValueError("Snapshot must be an absolute local-drive path")
    for component in re.split(r"[\\/]", tail[1:]):
        stem = component.split(".", 1)[0].upper()
        if (not component or component.endswith((" ", "."))
                or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
                or re.fullmatch(r"(?:COM|LPT)[1-9¹²³]", stem)
                or any(ord(c) < 32 or 127 <= ord(c) <= 159 or c in '<>:"|?*~' for c in component)):
            raise ValueError("Unsupported Windows snapshot path component")


def _check_local_drive(raw):
    import ctypes
    from ctypes import wintypes

    _validate_windows_spelling(raw)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel.GetDriveTypeW.restype = wintypes.UINT
    drive, _ = ntpath.splitdrive(raw)
    if kernel.GetDriveTypeW(drive + "\\") not in (2, 3):
        raise ValueError("Expected a local Windows drive, not a network or unknown drive")


def _reject_reparse(path):
    if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Snapshot path contains a reparse point")


def _ensure_stopped(path):
    """Validate the stopped source without opening a SQLite connection."""
    if os.name == "nt":
        _check_local_drive(os.fspath(path))
    path = Path(path)
    if os.name == "nt":
        for component in (path, *path.parents):
            _reject_reparse(component)
    if not path.is_file():
        raise ValueError(f"Database does not exist: {path}")
    for suffix in ("-wal", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        try:
            metadata = sidecar.lstat()
        except FileNotFoundError:
            continue
        if (os.name == "nt" and metadata.st_file_attributes & 0x005c1400
                or not stat.S_ISREG(metadata.st_mode) or metadata.st_size):
            raise ValueError("Database has pending SQLite state; stop the client cleanly and use a fresh snapshot")

    return path

def _read_database(path):
    """Only open stopped snapshots; this is not a lock against concurrent writers."""
    path = _ensure_stopped(path)
    db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
    except BaseException:
        db.close()
        raise
    return db


def windows_preflight(output, roots=(), databases=(), maps=()):
    """Check actual local source and output identity before creating staging.

    All discovered main/companion database paths must be supplied. Only a
    stopped quiescent snapshot on trusted paths is supported; this is not a
    guard against concurrent replacement.
    """
    import ctypes
    from ctypes import wintypes

    class Identity(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("file", ctypes.c_ubyte * 16)]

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
    kernel.CompareStringOrdinal.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.LPCWSTR, ctypes.c_int, wintypes.BOOL]
    kernel.CompareStringOrdinal.restype = ctypes.c_int

    class Tag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    def identity(path, directory):
        metadata = path.lstat()
        if (metadata.st_file_attributes & 0x005c1400
                or not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode))):
            raise ValueError("Unsupported snapshot path type or reparse point")
        handle = kernel.CreateFileW(str(path), 0x80, 7, None, 3, 0x02300000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            tag = Tag()
            if not kernel.GetFileInformationByHandleEx(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag)):
                raise ctypes.WinError(ctypes.get_last_error())
            if (tag.attributes & 0x005c1400 or tag.tag or bool(tag.attributes & 0x10) != directory
                    or kernel.GetFileType(handle) != 1):
                raise ValueError("Unsupported snapshot handle type or reparse point")
            result = Identity()
            if not kernel.GetFileInformationByHandleEx(handle, 18, ctypes.byref(result), ctypes.sizeof(result)):
                raise ctypes.WinError(ctypes.get_last_error())
            file_id = bytes(result.file)
            if result.volume == 0 or file_id == bytes(16):
                raise ValueError("Unknown snapshot path identity")
            return result.volume, file_id
        finally:
            kernel.CloseHandle(handle)

    def chain(raw, directory, absent=False):
        _check_local_drive(os.fspath(raw))
        path = Path(raw)
        ancestors = [identity(parent, True) for parent in reversed(path.parents)]
        try:
            terminal = identity(path, directory)
        except FileNotFoundError:
            if not absent:
                raise
            terminal = None
        return terminal, ancestors

    def overlaps(a, b):
        return (a[0] is not None and (a[0] == b[0] or a[0] in b[1])
                or b[0] is not None and b[0] in a[1])

    dest = chain(output, True, absent=True)
    if dest[0] is not None and any(Path(output).iterdir()):
        raise ValueError("Output directory must be new or empty")
    for root in roots:
        if overlaps(dest, chain(root, True)):
            raise ValueError("Source and output paths overlap")
    db_ids = set()
    for path in databases:
        db = chain(path, False)
        if overlaps(dest, db) or db[0] in db_ids:
            raise ValueError("Source database and output overlap or alias")
        _ensure_stopped(path)
        db_ids.add(db[0])
    old_paths, new_roots = [], []
    for mapping in maps:
        old, separator, new = mapping.partition("=")
        if not separator:
            raise ValueError("Invalid --map OLD=NEW")
        _validate_windows_spelling(old)
        old = old.replace("\\", "/")
        for prior in old_paths:
            # -1 asks the native ordinal comparison to use NUL-terminated
            # strings; lexical validation rejects embedded NULs.
            result = kernel.CompareStringOrdinal(prior, -1, old, -1, True)
            if not result:
                raise ctypes.WinError(ctypes.get_last_error())
            if result == 2:
                raise ValueError("Duplicate --map OLD path")
        target = chain(new, True)
        if overlaps(dest, target) or any(overlaps(prior, target) for prior in new_roots):
            raise ValueError("Mapped roots overlap or alias")
        old_paths.append(old)
        new_roots.append(target)
