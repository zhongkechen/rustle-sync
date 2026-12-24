# SPDX-License-Identifier: MPL-2.0
"""Release tooling checks run alongside the existing runner unit tests."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "packaging/check_release_version.py"
spec = importlib.util.spec_from_file_location("check_release_version", SCRIPT)
version_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(version_check)


class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "rust").mkdir()
        (self.root / "python/rustle_sync").mkdir(parents=True)

    def write_versions(self, rust, python, source=None):
        (self.root / "rust/Cargo.toml").write_text(f'[package]\nversion = "{rust}"\n', encoding="utf-8")
        (self.root / "python/pyproject.toml").write_text(f'[project]\nversion = "{python}"\n', encoding="utf-8")
        if source is None:
            source = f'__version__ = "{python}"\n'
        (self.root / "python/rustle_sync/__init__.py").write_text(source, encoding="utf-8")

    def check(self, **kwargs):
        return version_check.check_versions(self.root, **kwargs)

    def test_supported_versions(self):
        for rust, python in (
            ("1.2.3", "1.2.3"), ("0.5.0-alpha.1", "0.5.0a1"),
            ("0.5.0-alpha.2", "0.5.0a2"),
            ("0.0.0-beta.0", "0.0.0b0"), ("12.34.56-rc.10", "12.34.56rc10"),
        ):
            with self.subTest(rust=rust):
                self.write_versions(rust, python)
                self.assertEqual(self.check(), (rust, python))
                tag = "v" + rust
                self.assertEqual(self.check(tag=tag, ref=f"refs/tags/{tag}", prerelease="-" in rust), (rust, python))

    def test_invalid_semver_versions(self):
        for rust in (
            "01.2.3", "1.02.3", "1.2.03", "1.2", "v1.2.3", "1.2.3-alpha", "1.2.3-alpha.01",
            "1.2.3-beta.-1", "1.2.3-rc.1.2", "1.2.3-dev.1", "1.2.3-alpha.1+build",
            "1.2.3+metadata", "1.2.3a1", "1.2.3-ALPHA.1", "1.2.3-rc.١", "1.2.3\n",
            "1." + "9" * 130 + ".0",
        ):
            with self.subTest(rust=rust), self.assertRaises(ValueError):
                version_check.pep440_version(rust)

    def test_invalid_tag_ref_and_prerelease(self):
        self.write_versions("0.5.0-alpha.1", "0.5.0a1")
        valid = {"tag": "v0.5.0-alpha.1", "ref": "refs/tags/v0.5.0-alpha.1", "prerelease": True}
        for change in (
            {"tag": "v0.5.0a1"}, {"tag": "v0.5.0-beta.1"}, {"tag": "v0.5.0-alpha.01"},
            {"tag": "v0.5.0-alpha.1; echo bad"}, {"tag": "v0.5.0-alpha.1\n"},
            {"tag": "$(touch malicious)"}, {"ref": "refs/heads/master"}, {"ref": "refs/tags/v0.5.0"},
            {"ref": "refs/pull/1/merge"}, {"prerelease": False}, {"ref": None}, {"tag": None},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(**(valid | change))
        self.write_versions("1.2.3", "1.2.3")
        with self.assertRaises(ValueError):
            self.check(tag="v1.2.3", ref="refs/tags/v1.2.3", prerelease=True)
        with self.assertRaises(ValueError):
            self.check(prerelease=False)

    def test_version_drift(self):
        self.write_versions("1.2.3", "1.2.4", '__version__ = "1.2.3"\n')
        with self.assertRaises(ValueError):
            self.check()
        self.write_versions("1.2.3", "1.2.3", '__version__ = "1.2.4"\n')
        with self.assertRaises(ValueError):
            self.check()
        self.write_versions("1.2.4", "1.2.3")
        with self.assertRaises(ValueError):
            self.check()
        self.write_versions("1.2.3-alpha.1", "1.2.3a01")
        with self.assertRaises(ValueError):
            self.check()

    def test_source_version_must_be_unambiguous_literal(self):
        for source in (
            '__version__ = "1.2." + "3"\n', 'version = "1.2.3"\n',
            '__version__ = "1.2.3"\n__version__ = "1.2.4"\n',
            '__version__ = "1.2.3"\nif True:\n    __version__ = "1.2.4"\n',
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                self.write_versions("1.2.3", "1.2.3", source)
                self.check()


if __name__ == "__main__":
    unittest.main()
