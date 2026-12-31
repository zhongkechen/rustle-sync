# SPDX-License-Identifier: MPL-2.0
"""Read-only, local NTFS browse building block; not the Windows daemon API."""
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import struct

from .windows_names import windows_component_error
from .windows_paths import windows_server_path, windows_display_path
from .windows_identity import open_root_handle, source_policy


def _ordinary(raw):
    value = windows_server_path(str(raw))
    if value.startswith("\\\\"):
        raise OSError("UNC browsing is not yet supported; select a local drive")
    return value


def _kernel():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, args, result in (
        ("GetLogicalDrives", [], wintypes.DWORD),
        ("GetDriveTypeW", [wintypes.LPCWSTR], wintypes.UINT),
        ("GetFileInformationByHandleEx", [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD], wintypes.BOOL),
        ("GetDiskFreeSpaceExW", [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p, ctypes.c_void_p], wintypes.BOOL),
    ):
        function = getattr(kernel, name)
        function.argtypes, function.restype = args, result
    return kernel


def local_drive_roots():
    """Enumerate fixed local drive-letter roots; no UNC/network probing."""
    kernel = _kernel()
    mask = kernel.GetLogicalDrives()
    if not mask:
        raise ctypes.WinError(ctypes.get_last_error())
    return [chr(65 + i) + ":\\" for i in range(26)
            if mask & (1 << i) and kernel.GetDriveTypeW(chr(65 + i) + ":\\") == 3]


def _ascii_lower(value):
    return "".join(c.lower() if c.isascii() else c for c in value)


def _pin(stack, raw, *, listing=False):
    ordinary = _ordinary(raw)
    path = Path(ordinary)
    prefixes = [Path(path.anchor)]
    for part in path.parts[1:]:
        prefixes.append(prefixes[-1] / part)
    tokens = []
    for i, prefix in enumerate(prefixes):
        handle, token = stack.enter_context(open_root_handle(prefix, access=0x81 if listing and i == len(prefixes) - 1 else 0x80))
        # Normalized Windows path rejects DOS short names and drive aliases.
        canonical = windows_display_path(os.path.realpath(prefix, strict=True))
        if _ascii_lower(canonical) != _ascii_lower(str(prefix)):
            raise OSError("Windows path alias is not an ordinary directory spelling")
        if tokens and token.split(":")[0] != tokens[0].split(":")[0]:
            raise OSError("Windows browse path crossed a volume")
        tokens.append(token)
    return handle, tokens, canonical


def _entries(kernel, handle, path):
    # FILE_ID_BOTH_DIR_INFO is 8-byte aligned; FileName begins at byte 104.
    # The OS supplies directory-entry metadata without opening any child.
    buffer = (ctypes.c_uint64 * 8192)()
    first = True
    rows = []
    while True:
        ok = kernel.GetFileInformationByHandleEx(handle, 11 if first else 10,
                                                  ctypes.byref(buffer), ctypes.sizeof(buffer))
        first = False
        if not ok:
            error = ctypes.get_last_error()
            if error == 18:  # ERROR_NO_MORE_FILES
                break
            raise ctypes.WinError(error)
        raw = bytes(buffer)
        offset = 0
        while True:
            if offset + 104 > len(raw):
                raise OSError("Invalid Windows directory record")
            next_offset, = struct.unpack_from("<I", raw, offset)
            attributes, length = struct.unpack_from("<II", raw, offset + 56)
            end = offset + 104 + length
            if (not length or length % 2 or end > len(raw)
                    or next_offset and (next_offset < 104 + length or offset + next_offset >= len(raw))):
                raise OSError("Invalid Windows directory record")
            try:
                name = raw[offset + 104:end].decode("utf-16-le")
            except UnicodeDecodeError:
                name = ""
            if (name and source_policy(attributes, 0) == "ordinary"
                    and windows_component_error(name.encode("utf-8")) is None):
                if len(rows) >= 100_000:
                    raise OSError("Windows directory exceeds browse entry limit")
                rows.append(("dir" if attributes & 0x10 else "file", name, str(Path(path) / name)))
            if not next_offset:
                break
            offset += next_offset
    return sorted(rows, key=lambda row: row[1])


def browse(raw, restricted_root, excluded=()):
    """Read-only directory snapshot under a configured root.

    Verify ancestry by full pinned native identities, not string prefixes.
    Reject both ancestor/descendant overlap with explicitly excluded paths.
    """
    if os.name != "nt":
        raise OSError("Windows browse requires Windows")
    kernel = _kernel()
    with ExitStack() as stack:
        _, roots, _ = _pin(stack, restricted_root)
        handle, ids, canonical = _pin(stack, raw, listing=True)
        if roots[-1] not in ids:
            raise OSError("Windows directory outside configured root")
        for other in excluded:
            _, other_ids, _ = _pin(stack, other)
            if ids[-1] in other_ids or other_ids[-1] in ids:
                raise OSError("Windows directory overlaps protected location")
        rows = _entries(kernel, handle, canonical)
        available = ctypes.c_uint64()
        volume_root = "\\\\?\\Volume{" + ids[-1].split(":")[0] + "}\\"
        if not kernel.GetDiskFreeSpaceExW(volume_root, ctypes.byref(available), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        # Access checks open handles only, never create or modify files.
        access = []
        for rights in (0x82 | 0x4, 0x80 | 0x20):
            try:
                with open_root_handle(canonical, ids[-1], access=rights):
                    access.append(True)
            except OSError as error:
                if getattr(error, "winerror", None) not in (5, 19, 32, 33):
                    raise
                access.append(False)
        return canonical, available.value, True, access[0], access[1], rows
