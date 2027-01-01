# SPDX-License-Identifier: MPL-2.0
"""Synthetic PE table negative controls; no test executable is launched."""

import struct
import unittest

from pe_runtime_imports import imported_dlls, verify_system_only


def fixture(*, normal=b"KERNEL32.dll", delayed=b"WS2_32.dll"):
    # One raw-backed section containing two descriptor tables and DLL names.
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 68, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 88
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 108, 16)
    sec = opt + 240
    struct.pack_into("<IIII", data, sec + 8, 512, 0x1000, 512, 512)
    if normal:
        struct.pack_into("<II", data, opt + 112 + 8, 0x1000, 40)
        struct.pack_into("<I", data, 512 + 12, 0x1080)
        data[640:640 + len(normal)] = normal
    if delayed:
        struct.pack_into("<II", data, opt + 112 + 13 * 8, 0x1040, 64)
        struct.pack_into("<II", data, 576, 1, 0x1100)
        data[768:768 + len(delayed)] = delayed
    return data


class ImportTests(unittest.TestCase):
    def test_reads_both_descriptor_tables(self):
        self.assertEqual(verify_system_only(fixture()), {"kernel32.dll", "ws2_32.dll"})
        self.assertEqual(verify_system_only(fixture(delayed=None)), {"kernel32.dll"})

    def test_rejects_redistributables_and_non_os_libraries(self):
        for dll in (b"VCRUNTIME140.dll", b"MSVCP140.dll", b"ucrtbase.dll",
                    b"api-ms-win-crt-runtime-l1-1-0.dll", b"libcrypto-3-x64.dll",
                    b"sqlite3.dll", b"unknown.dll"):
            with self.subTest(dll=dll), self.assertRaisesRegex(ValueError, "Non-system"):
                verify_system_only(fixture(delayed=dll))
        self.assertIn("api-ms-win-core-synch-l1-2-0.dll",
                      verify_system_only(fixture(delayed=b"api-ms-win-core-synch-l1-2-0.dll")))

    def test_rejects_truncation_bad_rva_and_missing_terminal_descriptor(self):
        data = fixture()
        struct.pack_into("<I", data, 524, 0xFFFF)
        with self.assertRaisesRegex(ValueError, "RVA"):
            imported_dlls(data)
        with self.assertRaises(ValueError):
            imported_dlls(fixture()[:-1])
        data = fixture()
        struct.pack_into("<I", data, 88 + 112 + 8 + 4, 20)
        with self.assertRaisesRegex(ValueError, "terminal"):
            imported_dlls(data)
        with self.assertRaisesRegex(ValueError, "No Windows imports"):
            imported_dlls(fixture(normal=None, delayed=None))

    def test_rejects_non_rva_delay_import_and_path_name(self):
        data = fixture()
        struct.pack_into("<I", data, 576, 0)
        with self.assertRaisesRegex(ValueError, "RVA-based"):
            imported_dlls(data)
        with self.assertRaisesRegex(ValueError, "Invalid PE import"):
            imported_dlls(fixture(normal=b"..\\kernel32.dll"))
