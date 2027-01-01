# SPDX-License-Identifier: MPL-2.0

"""Offline tests of deterministic archive and native executable inspection contracts."""

from pathlib import Path
import os
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from cli_bootstrap_zip import (
    archive_bytes, archive_name, checksum_line, digest, source_version,
    validate_pe, verify_archive, write_archive, check_executable, windows_runtime_environment,
    EXE, LICENSE, MANIFEST, NOTICE,
)


def fixture_pe(machine=0x8664, *, flags=0x22, optional_magic=0x20B):
    # Synthetic header-only image for metadata/archive tests. Never execute it
    # or report it as native MSVC build evidence.
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 68, machine, 1, 0, 0, 0, 240, flags)
    struct.pack_into("<H", data, 88, optional_magic)
    return bytes(data)


class BootstrapZipTests(unittest.TestCase):
    def test_amd64_executable_header_only(self):
        validate_pe(fixture_pe())
        for invalid in (
            b"MZ", bytes(512), fixture_pe(machine=0x14C),
            fixture_pe(machine=0xAA64), fixture_pe(flags=0x2022),
            fixture_pe(optional_magic=0x10B), fixture_pe()[:100],
        ):
            with self.subTest(value=invalid[:8]):
                with self.assertRaises(ValueError):
                    validate_pe(invalid)

    def test_version_alignment_and_tag_ref_validation(self):
        version = source_version()
        self.assertEqual(source_version(tag="v" + version, ref="refs/tags/v" + version,
                                        prerelease="-" in version), version)
        for kwargs in (
            {"tag": "v" + version}, {"tag": "v999.0.0", "ref": "refs/tags/v999.0.0"},
            {"tag": "v" + version, "ref": "refs/heads/master"},
            {"tag": "v" + version, "ref": "refs/tags/v" + version,
             "prerelease": "-" not in version},
        ):
            with self.subTest(args=kwargs):
                with self.assertRaises(ValueError):
                    source_version(**kwargs)
        with self.assertRaises(ValueError):
            archive_name("../escape")

    def test_deterministic_zip_and_checksum_in_disposable_directories(self):
        binary = fixture_pe()
        license_bytes = b"fixture license"
        version = source_version()
        with TemporaryDirectory() as temp:
            root = Path(temp)
            a = write_archive(root / "a", binary, license_bytes, version)
            b = write_archive(root / "b", binary, license_bytes, version)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(a.name, archive_name(version))
            self.assertEqual(a.with_suffix(".zip.sha256").read_bytes(),
                             checksum_line(a.read_bytes(), a.name))
            self.assertEqual(verify_archive(a, binary, license_bytes, version), binary)
            with zipfile.ZipFile(a) as package:
                self.assertEqual(package.namelist(), sorted((EXE, LICENSE, NOTICE, MANIFEST)))
                self.assertIn(b'"runtime_supported": false', package.read(MANIFEST))
                self.assertIn(digest(binary).encode("ascii"), package.read(MANIFEST))
                self.assertIn(b"NOT AN INSTALLER OR PRODUCTION RELEASE", package.read(NOTICE))
                self.assertEqual(package.read(LICENSE), license_bytes)
            with self.assertRaises(FileExistsError):
                write_archive(root / "a", binary, license_bytes, version)

    def test_checksum_or_payload_change_is_rejected(self):
        binary = fixture_pe()
        version = source_version()
        with TemporaryDirectory() as temp:
            archive = write_archive(Path(temp) / "out", binary, b"license", version)
            archive.write_bytes(archive.read_bytes() + b"garbage")
            with self.assertRaisesRegex(ValueError, "checksum"):
                verify_archive(archive, binary, b"license", version)
            altered = fixture_pe()[:-1] + b"x"
            archive.write_bytes(archive_bytes(altered, b"license", version))
            archive.with_suffix(".zip.sha256").write_bytes(
                checksum_line(archive.read_bytes(), archive.name)
            )
            with self.assertRaisesRegex(ValueError, "expected bytes"):
                verify_archive(archive, binary, b"license", version)

    def test_extra_zip_members_rejected_even_with_matching_checksum(self):
        binary = fixture_pe()
        version = source_version()
        with TemporaryDirectory() as temp:
            archive = write_archive(Path(temp) / "out", binary, b"license", version)
            with zipfile.ZipFile(archive, "a") as package:
                package.writestr("../state", b"not permitted")
            archive.with_suffix(".zip.sha256").write_bytes(
                checksum_line(archive.read_bytes(), archive.name)
            )
            with self.assertRaisesRegex(ValueError, "ZIP members"):
                verify_archive(archive, binary, b"license", version)

    def test_tag_workflow_is_refused_before_creating_archive(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / EXE
            exe.write_bytes(fixture_pe())
            output = root / "out"
            script = Path(__file__).with_name("cli_bootstrap_zip.py").resolve()
            result = subprocess.run(
                [sys.executable, str(script), str(exe), str(output)],
                env={**os.environ, "GITHUB_REF": "refs/tags/v" + source_version()},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("must not run in a tag workflow", result.stderr)
            self.assertFalse(output.exists())

    def test_windows_environment_normalizes_keys_and_filters_tool_paths(self):
        for name in ("SYSTEMROOT", "SystemRoot", "systemroot"):
            with self.subTest(name=name):
                root = Path("Windows")
                source = {name: str(root), "Path": "compiler", "OPENSSL_CONF": "external",
                          "openssl_modules": "external", "TEMP": "tmp"}
                env = windows_runtime_environment(source)
                self.assertEqual(env, {"SYSTEMROOT": str(root), "PATH": os.pathsep.join(
                    (str(root / "System32"), str(root))), "TEMP": "tmp"})
                self.assertEqual(source["Path"], "compiler")

    def test_native_version_mismatch_is_rejected_without_running_fixture(self):
        version = source_version()
        response = type("Process", (), {"returncode": 0, "stdout": "rustle-sync 999.0.0\n"})
        with patch("cli_bootstrap_zip.subprocess.run", return_value=response) as run:
            with self.assertRaisesRegex(ValueError, "Executable version"):
                check_executable(fixture_pe(), version)
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
