# SPDX-License-Identifier: MPL-2.0
"""Check direct and delay-load dependencies of the native Windows bootstrap."""

import argparse
import re
import struct
from pathlib import Path

from cli_bootstrap_zip import validate_pe, check_executable, source_version


# Windows-provided libraries, not developer tool or redistributable DLLs.
# A newly needed OS library needs an explicit review here instead of relying
# on a hosted runner's installed software or on arbitrary System32 contents.
SYSTEM_DLLS = frozenset((
    "advapi32", "bcrypt", "bcryptprimitives", "cabinet", "cfgmgr32",
    "combase", "comctl32", "crypt32", "cryptbase", "cryptnet", "dbghelp",
    "dnsapi", "gdi32", "iphlpapi", "kernel32", "kernelbase", "mswsock",
    "ncrypt", "netapi32", "normaliz", "ntdll", "ole32", "oleaut32",
    "powrprof", "psapi", "rpcrt4", "secur32", "setupapi", "shell32",
    "shlwapi", "user32", "userenv", "version", "winhttp", "winmm",
    "wintrust", "ws2_32", "wsock32", "wldap32",
))
API_SET_PREFIXES = ("api-ms-win-core-", "api-ms-win-security-", "ext-ms-win-")


def imported_dlls(data):
    """Read bounded PE32+ import and delay-import descriptors by RVA.

    The input is a build artifact, not executed. Reject malformed tables
    rather than silently declaring a broken image dependency-free.
    """
    validate_pe(data)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    directories = struct.unpack_from("<I", data, opt + 108)[0]
    if directories > (opt_size - 112) // 8:
        raise ValueError("Truncated PE data directories")
    sections = []
    for i in range(count):
        entry = opt + opt_size + i * 40
        virtual_size, rva, size, offset = struct.unpack_from("<IIII", data, entry + 8)
        if offset + size > len(data):
            raise ValueError("Section extends beyond PE file")
        sections.append((rva, max(virtual_size, size), offset, size))

    def file_range(rva, length):
        if not rva:
            raise ValueError("Null PE import RVA")
        matches = [(offset + rva - start, size - (rva - start))
                   for start, extent, offset, size in sections
                   if start <= rva < start + extent]
        if len(matches) != 1 or matches[0][1] < length:
            raise ValueError("Unmapped or truncated PE import RVA")
        return matches[0]

    names = set()
    for index, stride, name_offset in ((1, 20, 12), (13, 32, 4)):
        if index >= directories:
            continue
        rva, size = struct.unpack_from("<II", data, opt + 112 + index * 8)
        if not rva and not size:
            continue
        if size < stride:
            raise ValueError("Truncated PE import descriptors")
        # The directory can include more than its descriptor array. Stop
        # at the required null descriptor, but stay in the declared bounds.
        start, _ = file_range(rva, size)
        for offset in range(start, start + size - stride + 1, stride):
            descriptor = data[offset:offset + stride]
            if not any(descriptor):
                break
            if index == 13 and struct.unpack_from("<I", descriptor)[0] != 1:
                raise ValueError("Expected RVA-based delay import")
            name_rva = struct.unpack_from("<I", descriptor, name_offset)[0]
            name, remaining = file_range(name_rva, 1)
            end = data.find(b"\0", name, name + min(remaining, 260))
            if end == -1:
                raise ValueError("Unterminated PE import name")
            dll = data[name:end].decode("ascii").lower()
            if not re.fullmatch(r"[a-z0-9_.-]+\.dll", dll):
                raise ValueError("Invalid PE import library name")
            names.add(dll)
        else:
            raise ValueError("Missing terminal PE import descriptor")
    if not names:
        raise ValueError("No Windows imports found")
    return names


def verify_system_only(data):
    names = imported_dlls(data)
    unexpected = sorted(dll for dll in names
                        if dll.removesuffix(".dll") not in SYSTEM_DLLS
                        and not dll.startswith(API_SET_PREFIXES))
    if unexpected:
        raise ValueError("Non-system runtime DLL imports: " + ", ".join(unexpected))
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--check-cli", action="store_true")
    args = parser.parse_args()
    data = args.exe.read_bytes()
    print("Direct and delay imports:", ", ".join(sorted(verify_system_only(data))))
    if args.check_cli:
        check_executable(data, source_version())
        print("Static-runtime bootstrap CLI contract passed from clean directory")


if __name__ == "__main__":
    main()
