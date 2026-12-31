# SPDX-License-Identifier: MPL-2.0

import ctypes
from ctypes import wintypes
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "windows_stream_policy", ROOT / "python" / "rustle_sync" / "windows_stream_policy.py",
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class WindowsStreamPolicyTests(unittest.TestCase):
    def test_shared_name_vectors(self):
        functions = {
            "native": policy.stream_to_attribute,
            "wire": policy.attribute_to_stream,
            "record": policy.stream_record_to_attribute,
        }
        count = 0
        for line in (ROOT / "resources/test-vectors/windows-stream-policy.tsv").read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            kind, encoded, mapped = line.split("\t")
            name = bytes.fromhex(encoded)
            expected = None if mapped == "-" else bytes.fromhex(mapped)
            with self.subTest(kind=kind, name=name):
                self.assertEqual(functions[kind](name), expected)
                if expected is not None and kind in ("native", "wire"):
                    reverse = "wire" if kind == "native" else "native"
                    self.assertEqual(functions[reverse](expected), name)
            count += 1
        self.assertGreaterEqual(count, 40)

    def test_value_size_is_not_absence(self):
        for size, allowed in ((0, False), (1, True), (65535, True), (65536, True),
                              (65537, False), (2**64 - 1, False), (-1, False), (True, False)):
            self.assertIs(policy.transferable_size(size), allowed)


if os.name == "nt":
    class NativeStreamPolicyTests(unittest.TestCase):
        def streams(self, path):
            class StreamData(ctypes.Structure):
                _fields_ = [("size", ctypes.c_int64), ("name", wintypes.WCHAR * 296)]

            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            first = kernel.FindFirstStreamW
            first.argtypes = (wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(StreamData), wintypes.DWORD)
            first.restype = wintypes.HANDLE
            next_stream = kernel.FindNextStreamW
            next_stream.argtypes = (wintypes.HANDLE, ctypes.POINTER(StreamData))
            next_stream.restype = wintypes.BOOL
            close = kernel.FindClose
            close.argtypes = (wintypes.HANDLE,)
            close.restype = wintypes.BOOL
            data = StreamData()
            handle = first(str(path), 0, ctypes.byref(data), 0)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                names = [data.name.encode("utf-8")]
                while next_stream(handle, ctypes.byref(data)):
                    names.append(data.name.encode("utf-8"))
                if ctypes.get_last_error() != 38:  # ERROR_HANDLE_EOF
                    raise ctypes.WinError(ctypes.get_last_error())
                return names
            finally:
                close(handle)

        def test_native_named_data_stream_is_separate_from_ordinary_path(self):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                base = root / "ordinary.dat"
                base.write_bytes(b"base file")
                attr = b"user.rustle.ntfs.label"
                external = Path(str(base) + ":Zone.Identifier:$DATA")
                external.write_bytes(b"local metadata")
                with policy.NativeStreams(base) as streams:
                    identity = streams.identity
                    self.assertEqual(streams.list(), {})
                    self.assertIsNone(streams.read(attr))
                    self.assertFalse(streams.remove_staged(attr))
                    streams.write_staged(attr, b"first")
                    self.assertEqual(streams.read(attr), b"first")
                    self.assertEqual(streams.list(), {attr: 5})
                    streams.write_staged(attr, b"2")
                    self.assertEqual(streams.read(attr), b"2")
                    self.assertIn(b":rustle.user.label:$DATA", self.streams(base))
                    self.assertEqual(base.read_bytes(), b"base file")
                    self.assertEqual(external.read_bytes(), b"local metadata")
                    self.assertEqual(list(root.iterdir()), [base])
                    with self.assertRaises(OSError):
                        streams.write_staged(b"user.Zone.Identifier", b"x")
                    with self.assertRaises(OSError):
                        streams.remove_staged(b"user.Zone.Identifier")
                    for invalid in (b"", bytes(65537)):
                        with self.assertRaises(OSError):
                            streams.write_staged(attr, invalid)
                    self.assertEqual(streams.read(attr), b"2")
                # A fresh process opens the same NTFS file using the retained identity.
                import subprocess
                import sys
                subprocess.run([
                    sys.executable, "-c",
                    "import importlib.util,sys; "
                    "spec=importlib.util.spec_from_file_location('policy',sys.argv[1]); "
                    "m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
                    "s=m.NativeStreams(sys.argv[2],tuple(bytes.fromhex(x) for x in sys.argv[3:])); "
                    "assert s.read(b'user.rustle.ntfs.label') == b'2'; s.close()",
                    str(ROOT / "python" / "rustle_sync" / "windows_stream_policy.py"),
                    str(base), *(part.hex() for part in identity),
                ], check=True)
                with policy.NativeStreams(base, identity) as restarted:
                    self.assertEqual(restarted.read(attr), b"2")
                    self.assertTrue(restarted.remove_staged(attr))
                    self.assertIsNone(restarted.read(attr))
                self.assertEqual(external.read_bytes(), b"local metadata")
                self.assertEqual(base.read_bytes(), b"base file")
                # Keep old base allocated so its file ID cannot be reused.
                moved = root / "old.dat"
                base.rename(moved)
                base.write_bytes(b"replacement")
                with self.assertRaises(OSError):
                    policy.NativeStreams(base, identity)

        def test_native_unavailable_is_not_missing(self):
            with tempfile.TemporaryDirectory() as directory:
                base = Path(directory) / "base.dat"
                base.write_bytes(b"base")
                attr = b"user.rustle.ntfs.label"
                owned = Path(str(base) + ":rustle.user.label:$DATA")
                for value in (b"", bytes(65537)):
                    owned.write_bytes(value)
                    with policy.NativeStreams(base) as streams:
                        with self.assertRaises(OSError):
                            streams.list()
                        with self.assertRaises(OSError):
                            streams.read(attr)
                    owned.unlink()
                owned.write_bytes(b"locked")
                with policy.NativeStreams(base) as streams:
                    handle = streams._open(str(owned), 0x40000000, 0, 3)
                    try:
                        with self.assertRaises(OSError):
                            streams.read(attr)
                    finally:
                        streams._kernel.CloseHandle(handle)
                    self.assertEqual(streams.read(attr), b"locked")
                linked = Path(directory) / "linked.dat"
                os.link(base, linked)
                with policy.NativeStreams(base) as streams:
                    with self.assertRaises(OSError):
                        streams.write_staged(attr, b"no")
                    with self.assertRaises(OSError):
                        streams.remove_staged(attr)
                self.assertEqual(owned.read_bytes(), b"locked")
                linked.unlink()
                owned.unlink()
                alias = Path(str(base) + ":RUSTLE.USER.LABEL:$DATA")
                alias.write_bytes(b"unchanged")
                with policy.NativeStreams(base) as streams:
                    with self.assertRaises(OSError):
                        streams.write_staged(attr, b"new")
                self.assertEqual(alias.read_bytes(), b"unchanged")
                with self.assertRaises(OSError):
                    policy.NativeStreams(owned)

elif hasattr(os, "setxattr"):
    class NativeUnixMetadataPolicyTests(unittest.TestCase):
        def test_mapped_linux_xattr_is_supported_on_a_disposable_file(self):
            with tempfile.TemporaryDirectory() as directory:
                base = Path(directory) / "ordinary.dat"
                base.write_bytes(b"base file")
                attribute = policy.stream_to_attribute(b"rustle.user.label")
                os.setxattr(base, attribute, b"first")
                self.assertEqual(os.getxattr(base, attribute), b"first")
                os.setxattr(base, attribute, b"second")
                self.assertEqual(os.getxattr(base, attribute), b"second")
                self.assertIn(os.fsdecode(attribute), os.listxattr(base))
                os.removexattr(base, attribute)
                self.assertNotIn(os.fsdecode(attribute), os.listxattr(base))
                self.assertEqual(base.read_bytes(), b"base file")
