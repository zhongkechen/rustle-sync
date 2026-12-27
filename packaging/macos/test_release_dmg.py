# SPDX-License-Identifier: MPL-2.0
"""Offline policy and command-order tests, not Apple signing/notarization tests."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_dmg as release

TEAM = "123456ABCD"
IDENTITY = "A" * 40
SUBMISSION = "12345678-1234-1234-1234-123456789abc"
NAME = "rustle-sync-0.6.0-macos-arm64.dmg"


def config():
    # Deliberately non-usable synthetic values; never passed to Apple's tools.
    return {
        "APPLE_DEVELOPER_ID_P12_BASE64": base64.b64encode(b"fixture").decode(),
        "APPLE_DEVELOPER_ID_P12_PASSWORD": "fixture-password",
        "APPLE_DEVELOPER_TEAM_ID": TEAM,
        "APPLE_NOTARY_KEY_P8_BASE64": base64.b64encode(b"-----BEGIN PRIVATE KEY-----\nfixture").decode(),
        "APPLE_NOTARY_KEY_ID": "ABCDEFG123",
        "APPLE_NOTARY_ISSUER_ID": SUBMISSION,
    }


class ReleasePolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dmg = self.root / NAME
        self.dmg.write_bytes(b"synthetic bytes, not a DMG")
        self.output = self.root / "result"

    def test_every_credential_required(self):
        for name in release.CONFIG_NAMES:
            with self.subTest(name=name):
                values = config()
                values.pop(name)
                with self.assertRaisesRegex(release.ReleaseError, name):
                    release.read_config(values)

    def test_cli_missing_credentials_fail_before_output(self):
        env = {k: v for k, v in os.environ.items() if k not in release.CONFIG_NAMES}
        run = subprocess.run([
            sys.executable, str(release.HERE / "release_dmg.py"), "--tag", "v0.6.0",
            "--input-dir", str(self.root), "--output-dir", str(self.output),
        ], env=env, capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("Missing macOS release credentials", run.stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_credential_values_do_not_echo_values(self):
        for name, value in (
            ("APPLE_DEVELOPER_ID_P12_BASE64", "private-invalid-!"),
            ("APPLE_DEVELOPER_TEAM_ID", "private-invalid-team"),
            ("APPLE_NOTARY_ISSUER_ID", "private-invalid-id"),
            ("APPLE_NOTARY_KEY_P8_BASE64", "private-invalid-key"),
        ):
            with self.subTest(name=name):
                with self.assertRaises(release.ReleaseError) as caught:
                    release.read_config(config() | {name: value})
                self.assertNotIn(value, str(caught.exception))

    def test_canonical_tag(self):
        self.assertEqual(release.release_version("v0.6.0"), "0.6.0")
        self.assertEqual(release.release_version("v0.6.0-rc.1"), "0.6.0-rc.1")
        for tag in ("0.6.0", "v0.06.0", "v0.6.0;evil", "v0.6.0/"):
            with self.assertRaises(release.ReleaseError):
                release.release_version(tag)

    def test_input_checksum_and_filename(self):
        checksum = self.root / (NAME + ".sha256")
        checksum.write_text(f"{release.digest(self.dmg)}  {NAME}\n")
        self.assertEqual(release.verify_download(NAME, self.root), self.dmg)
        checksum.write_text(f"{release.digest(self.dmg)}  another.dmg\n")
        with self.assertRaises(release.ReleaseError):
            release.verify_download(NAME, self.root)
        checksum.write_text(f"{'0'*64}  {NAME}\n")
        with self.assertRaises(release.ReleaseError):
            release.verify_download(NAME, self.root)

    def test_identity_is_unique_developer_id_application_of_team(self):
        listing = f'  1) {IDENTITY} "Developer ID Application: Test ({TEAM})"\n'
        self.assertEqual(release.select_identity(listing, TEAM), IDENTITY)
        for invalid in (listing.replace("Developer ID Application", "Apple Development"),
                        listing.replace(TEAM, "123456XYZQ"), listing + listing):
            with self.assertRaises(release.ReleaseError):
                release.select_identity(invalid, TEAM)

    def test_notary_response_requires_id_and_status(self):
        self.assertEqual(release.parse_notary_response(json.dumps({"id": SUBMISSION, "status": "Accepted"})),
                         (SUBMISSION, "Accepted"))
        for invalid in ("", "{}", '{"id":"garbage","status":"Accepted"}',
                        json.dumps({"id": SUBMISSION, "status": None})):
            with self.assertRaises(release.ReleaseError):
                release.parse_notary_response(invalid)

    def run_notary_policy(self, status, *, submit_exit=0, log_exit=0, fail_staple=False):
        commands = []
        def run(*args, **_kwargs):
            commands.append(args[:3])
            if args[:3] == ("xcrun", "notarytool", "submit"):
                return SimpleNamespace(returncode=submit_exit, stdout=json.dumps({"id": SUBMISSION, "status": status}))
            if args[:3] == ("xcrun", "notarytool", "log"):
                return SimpleNamespace(returncode=log_exit, stdout='{"issues":[]}')
            if args[:3] == ("xcrun", "stapler", "staple") and fail_staple:
                raise release.ReleaseError("synthetic command failure")
            return SimpleNamespace(returncode=0, stdout="")
        with patch.object(release, "run_tool", side_effect=run):
            if status == "Accepted" and not submit_exit and not log_exit and not fail_staple:
                release.notarize(self.dmg, self.root, release.read_config(config()))
            else:
                with self.assertRaises(release.ReleaseError):
                    release.notarize(self.dmg, self.root, release.read_config(config()))
        return commands

    def test_notary_rejection_or_timeout_never_staples(self):
        for status, submit_exit, log_exit in (
            ("Invalid", 0, 0), ("In Progress", 1, 0), ("Accepted", 1, 0), ("Accepted", 0, 1),
        ):
            with self.subTest(status=status, submit_exit=submit_exit, log_exit=log_exit):
                calls = self.run_notary_policy(status, submit_exit=submit_exit, log_exit=log_exit)
                self.assertNotIn(("xcrun", "stapler", "staple"), calls)
                self.assertFalse(self.output.exists())

    def test_notary_accepted_then_staple_then_validate(self):
        calls = self.run_notary_policy("Accepted")
        self.assertEqual(calls, [
            ("xcrun", "notarytool", "submit"), ("xcrun", "notarytool", "log"),
            ("xcrun", "stapler", "staple"), ("xcrun", "stapler", "validate"),
        ])
        self.assertFalse((self.root / "AuthKey.p8").exists())
        self.assertFalse(self.output.exists())

    def test_failed_staple_does_not_continue_to_validation(self):
        calls = self.run_notary_policy("Accepted", fail_staple=True)
        self.assertNotIn(("xcrun", "stapler", "validate"), calls)
        self.assertFalse(self.output.exists())

    def test_checksum_only_after_final_staple_validation(self):
        with patch.object(release, "run_tool", side_effect=release.ReleaseError("invalid ticket")):
            with self.assertRaises(release.ReleaseError):
                release.publish_verified(self.dmg, self.output, self.root, NAME)
        self.assertFalse(self.output.exists())
        def validate(*args):
            self.assertEqual(args[:3], ("xcrun", "stapler", "validate"))
            self.assertFalse(self.output.exists())
            self.dmg.write_bytes(b"synthetic final bytes")
        with patch.object(release, "run_tool", side_effect=validate):
            release.publish_verified(self.dmg, self.output, self.root, NAME)
        final = (self.output / NAME).read_bytes()
        self.assertEqual(final, b"synthetic final bytes")
        self.assertEqual((self.output / (NAME + ".sha256")).read_text(),
                         f"{hashlib.sha256(final).hexdigest()}  {NAME}\n")

    def test_existing_artifact_unchanged(self):
        self.output.mkdir()
        old = self.output / NAME
        old.write_bytes(b"previous")
        with patch.object(release, "run_tool") as runner:
            with self.assertRaises(release.ReleaseError):
                release.publish_verified(self.dmg, self.output, self.root, NAME)
            runner.assert_not_called()
        self.assertEqual(old.read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()
