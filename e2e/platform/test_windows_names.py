# SPDX-License-Identifier: MPL-2.0

"""Cross-language native NTFS name observations; no daemon or writes by probe."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
from rustle_sync.windows_name_observation import DirectoryNames, observe

RUST_PROBE = None


class ExactNameTests(unittest.TestCase):
    def test_exact_wire_spelling(self):
        snapshot = DirectoryNames(False, (b"Readme", "café".encode(), "𐐷".encode()))
        self.assertTrue(snapshot.contains_exact(b"Readme"))
        self.assertFalse(snapshot.contains_exact(b"README"))
        self.assertTrue(snapshot.contains_exact("café".encode()))
        self.assertFalse(snapshot.contains_exact("cafe\u0301".encode()))
        self.assertTrue(snapshot.contains_exact("𐐷".encode()))


@unittest.skipUnless(sys.platform == "win32", "native Windows test")
class NativeNamesTests(unittest.TestCase):
    def snapshot(self, root, expected_names):
        python = observe(root)
        result = subprocess.run([str(RUST_PROBE), str(root)], check=True,
                                stdout=subprocess.PIPE, text=True, encoding="ascii")
        flag, *lines = result.stdout.splitlines()
        self.assertIn(flag, ("sensitive", "insensitive"))
        rust = DirectoryNames(flag == "sensitive", tuple(bytes.fromhex(x) for x in lines))
        self.assertEqual(rust, python)
        self.assertEqual(python.names, tuple(sorted(x.encode("utf-8") for x in expected_names)))
        return python

    def test_case_only_rename_and_distinct_unicode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "Readme"
            first.write_bytes(b"case")
            (root / "café").write_bytes(b"NFC")
            (root / "cafe\u0301").write_bytes(b"NFD")
            result = self.snapshot(root, ["Readme", "café", "cafe\u0301"])
            self.assertFalse(result.case_sensitive, "expected ordinary case-insensitive NTFS")
            self.assertFalse(result.contains_exact(b"README"))
            self.assertEqual((root / "README").read_bytes(), b"case")
            first.rename(root / "README")
            after = self.snapshot(root, ["README", "café", "cafe\u0301"])
            self.assertFalse(after.contains_exact(b"Readme"))
            self.assertEqual((root / "README").read_bytes(), b"case")
            self.assertEqual((root / "café").read_bytes(), b"NFC")
            self.assertEqual((root / "cafe\u0301").read_bytes(), b"NFD")

    def test_case_sensitive_directory_if_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", str(root), "enable"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode:
                self.skipTest(f"cannot enable case sensitivity on runner (fsutil exit {result.returncode})")
            (root / "Readme").write_bytes(b"first")
            with (root / "README").open("xb") as file:
                file.write(b"second")
            snapshot = self.snapshot(root, ["Readme", "README"])
            self.assertTrue(snapshot.case_sensitive)
            self.assertEqual((root / "Readme").read_bytes(), b"first")
            self.assertEqual((root / "README").read_bytes(), b"second")

    def test_refuses_non_directory_and_missing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ordinary = root / "ordinary"
            ordinary.write_bytes(b"unchanged")
            for path in (ordinary, root / "missing"):
                with self.subTest(path=path):
                    with self.assertRaises((ValueError, OSError)):
                        observe(path)
                    result = subprocess.run([str(RUST_PROBE), str(path)],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")
            self.assertEqual(ordinary.read_bytes(), b"unchanged")
            self.snapshot(root, ["ordinary"])

    def test_long_non_bmp_path_and_non_english_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path("\\\\?\\" + os.path.abspath(tmp))
            for _ in range(5):
                root /= "资料𐐷" * 16
                root.mkdir()
            self.assertGreater(len(str(root).encode("utf-16-le")) // 2, 260)
            name = "报告𐐷.数据"
            (root / name).write_bytes(b"long")
            # Pass ordinary absolute path to both methods; implementation
            # internally handles the extended namespace.
            plain = Path(str(root)[4:])
            self.snapshot(plain, [name])
            self.assertEqual((root / name).read_bytes(), b"long")
            # Explicit bottom-up cleanup via long-path-capable spelling.
            (root / name).unlink()
            for _ in range(5):
                root.rmdir()
                root = root.parent


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-probe", type=Path)
    options = parser.parse_args()
    RUST_PROBE = options.rust_probe
    if sys.platform == "win32" and RUST_PROBE is None:
        parser.error("--rust-probe is required for native tests")
    unittest.main(argv=[sys.argv[0]], verbosity=2)
