# SPDX-License-Identifier: MPL-2.0
"""Exercise the release preparation CLI with synthetic local release archives."""

import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from check_tap_update import check
from prepare_tap import HERE, sha256

TAG = "v0.6.0"
VERSION = TAG[1:]
DMG = f"rustle-sync-{VERSION}-macos-arm64.dmg"


class PrepareTapTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.output = self.root / "prepared"
        self.release_file = self.root / "release.json"
        (self.downloads / DMG).write_bytes(b"Synthetic DMG bytes, never installed")
        self.checksum = self.downloads / (DMG + ".sha256")
        self.checksum.write_text(f"{sha256(self.downloads / DMG)}  {DMG}\n")
        self.archive = self.downloads / (TAG + ".tar.gz")
        self.write_source()
        self.release = {
            "tag_name": TAG, "draft": False, "prerelease": False,
            "published_at": "2026-01-01T00:00:00Z",
        }
        self.set_assets()

    def set_assets(self):
        self.release["assets"] = [{
            "name": name, "state": "uploaded", "size": (self.downloads / name).stat().st_size,
            "digest": "sha256:" + sha256(self.downloads / name),
        } for name in (DMG, DMG + ".sha256")]

    def write_source(self, *, crate_version=VERSION, lock_version=VERSION, omit=None,
                     linked_assets=True):
        with tarfile.open(self.archive, "w:gz") as tar:
            files = {
                "rust/Cargo.toml": f'[package]\nname = "rustle-sync"\nversion = "{crate_version}"\n',
                "rust/Cargo.lock": f'[[package]]\nname = "rustle-sync"\nversion = "{lock_version}"\n',
                "resources/assets/index.html": "<title>Rustle Sync</title>",
                "resources/assets/app.js": "void 0;",
                "resources/assets/app.css": "body {}",
                "resources/assets/link.html": "link",
                "resources/assets/link.js": "void 0;",
                "resources/assets/link.css": "body {}",
                "resources/tls/ffdhe2048.pem": "synthetic PEM fixture",
            }
            for name, value in files.items():
                if name == omit:
                    continue
                data = value.encode()
                item = tarfile.TarInfo("rustle-sync-" + VERSION + "/" + name)
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
            if linked_assets:
                item = tarfile.TarInfo("rustle-sync-" + VERSION + "/rust/assets")
                item.type = tarfile.SYMTYPE
                item.linkname = "../resources/assets"
                tar.addfile(item)

    def run_prepare(self, *, tag=TAG, ok=True):
        self.release_file.write_text(json.dumps(self.release))
        run = subprocess.run([
            sys.executable, str(HERE / "prepare_tap.py"), "--tag", tag,
            "--release-json", str(self.release_file), "--downloads", str(self.downloads),
            "--output", str(self.output),
        ], text=True, capture_output=True)
        if ok:
            self.assertEqual(run.returncode, 0, run.stderr)
        else:
            self.assertNotEqual(run.returncode, 0, run.stdout)
            self.assertFalse(self.output.exists(), "Invalid release must not create tap output")
        return run

    def test_valid_stable_download_renders_distinct_packages(self):
        self.run_prepare()
        cask = (self.output / "Casks/rustle-sync.rb").read_text()
        formula = (self.output / "Formula/rustle-sync-cli.rb").read_text()
        self.assertIn(f'version "{VERSION}"', cask)
        self.assertIn(f'sha256 "{sha256(self.downloads / DMG)}"', cask)
        self.assertIn(f'v{VERSION}.tar.gz"', formula)
        self.assertIn(f'sha256 "{sha256(self.archive)}"', formula)
        self.assertNotIn("sha256 :no_check", cask)
        self.assertNotIn("xattr", cask)
        self.assertIn("not notarized by Apple", cask)
        self.assertIn("Open Anyway", cask)
        self.assertNotIn("zap ", cask)
        self.assertNotIn("\n  binary ", cask)
        self.assertIn('uninstall quit: "io.github.zhongkechen.rustle-sync"', cask)
        self.assertIn("depends_on :macos", cask)
        self.assertLess(cask.index("uninstall quit:"), cask.index("caveats <<~EOS"))
        self.assertIn("class RustleSyncCli < Formula", formula)
        self.assertIn('var/"rustle-sync-cli"', formula)
        self.assertIn('"listening_port": 36482', formula)
        self.assertIn('127.0.0.1:8889', formula)
        self.assertIn('formula_opt_prefix("openssl@3")', formula)
        self.assertIn('system "cargo", "install", *std_cargo_args(path: "rust")', formula)
        self.assertIn("post_install_steps do", formula)
        self.assertNotIn("def post_install", formula)

    def test_ineligible_tag(self):
        for tag in ("v0.6.0-alpha.1", "v0.06.0", "0.6.0", "v0.6.0;evil", "v0.6.0\n"):
            with self.subTest(tag=tag):
                self.run_prepare(tag=tag, ok=False)

    def test_ineligible_release_metadata(self):
        valid = copy.deepcopy(self.release)
        for field, value in (("draft", True), ("prerelease", True), ("tag_name", "v0.6.1"), ("published_at", None)):
            with self.subTest(field=field):
                self.release = valid | {field: value}
                self.run_prepare(ok=False)

    def test_missing_and_duplicate_assets(self):
        valid = self.release["assets"]
        for assets in (valid[:1], valid + valid[:1]):
            with self.subTest(assets=assets):
                self.release["assets"] = assets
                self.run_prepare(ok=False)

    def test_incomplete_download(self):
        (self.downloads / DMG).write_bytes(b"short")
        self.run_prepare(ok=False)

    def test_wrong_digest_in_release_metadata(self):
        self.release["assets"][0]["digest"] = "sha256:" + "0" * 64
        self.run_prepare(ok=False)

    def test_checksum_content_tamper(self):
        (self.downloads / DMG).write_bytes(b"new bytes unrelated to checksum")
        self.set_assets()
        self.run_prepare(ok=False)

    def test_checksum_wrong_filename_and_extra_entry(self):
        digest = hashlib.sha256((self.downloads / DMG).read_bytes()).hexdigest()
        for checksum in (f"{digest}  other.dmg\n", f"{digest}  {DMG}\n{digest}  other.dmg\n"):
            self.checksum.write_text(checksum)
            self.set_assets()
            self.run_prepare(ok=False)

    def test_source_version_mismatch(self):
        for fields in ({"crate_version": "0.6.1"}, {"lock_version": "0.6.1"}):
            self.write_source(**fields)
            self.run_prepare(ok=False)

    def test_source_missing_resources(self):
        for fields in ({"omit": "resources/assets/app.js"}, {"linked_assets": False}):
            self.write_source(**fields)
            self.run_prepare(ok=False)

    def test_never_overwrites_previous_output(self):
        self.run_prepare()
        original = self.output / "Casks/rustle-sync.rb"
        original.write_text("previous")
        run = subprocess.run([
            sys.executable, str(HERE / "prepare_tap.py"), "--tag", TAG, "--release-json",
            str(self.release_file), "--downloads", str(self.downloads), "--output", str(self.output),
        ], text=True, capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(original.read_text(), "previous")

    def test_tap_version_guard(self):
        self.run_prepare()
        current = self.root / "tap"
        current.mkdir()
        check(TAG, current, self.output)
        path = current / "Casks/rustle-sync.rb"
        path.parent.mkdir()
        original = (self.output / "Casks/rustle-sync.rb").read_text()
        path.write_text(original.replace('version "0.6.0"', 'version "0.5.9"'))
        check(TAG, current, self.output)
        path.write_text(original)
        check(TAG, current, self.output)
        for bad in (original.replace('version "0.6.0"', 'version "0.6.1"'),
                    original.replace('version "0.6.0"', 'version "0.6.0-alpha.1"'),
                    original + "\n# modified existing pin\n"):
            path.write_text(bad)
            with self.assertRaises(ValueError):
                check(TAG, current, self.output)
        path.unlink()
        path.symlink_to(self.output / "Casks/rustle-sync.rb")
        with self.assertRaises(ValueError):
            check(TAG, current, self.output)


if __name__ == "__main__":
    unittest.main()
