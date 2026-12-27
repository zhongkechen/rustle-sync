# SPDX-License-Identifier: MPL-2.0
"""Sign, notarize, staple and verify a public DMG in a protected release job."""

import argparse
import base64
import binascii
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_release_version import VERSION

CONFIG_NAMES = (
    "APPLE_DEVELOPER_ID_P12_BASE64", "APPLE_DEVELOPER_ID_P12_PASSWORD",
    "APPLE_DEVELOPER_TEAM_ID", "APPLE_NOTARY_KEY_P8_BASE64",
    "APPLE_NOTARY_KEY_ID", "APPLE_NOTARY_ISSUER_ID",
)


class ReleaseError(Exception):
    """An error whose text is safe to show in a public CI log."""


def release_version(tag):
    if not isinstance(tag, str) or not tag.startswith("v") or len(tag) > 128 or not VERSION.fullmatch(tag[1:]):
        raise ReleaseError("Expected canonical release tag vX.Y.Z or vX.Y.Z-{alpha,beta,rc}.N")
    return tag[1:]


def read_config(environment):
    missing = [name for name in CONFIG_NAMES if not environment.get(name, "").strip()]
    if missing:
        raise ReleaseError("Missing macOS release credentials: " + ", ".join(missing))
    values = {name: environment[name] for name in CONFIG_NAMES}
    for name in ("APPLE_DEVELOPER_TEAM_ID", "APPLE_NOTARY_KEY_ID"):
        if not re.fullmatch(r"[A-Z0-9]{10}", values[name]):
            raise ReleaseError(f"Invalid {name} format")
    try:
        if str(uuid.UUID(values["APPLE_NOTARY_ISSUER_ID"])) != values["APPLE_NOTARY_ISSUER_ID"].lower():
            raise ValueError
    except ValueError:
        raise ReleaseError("Invalid APPLE_NOTARY_ISSUER_ID format") from None
    for name in ("APPLE_DEVELOPER_ID_P12_BASE64", "APPLE_NOTARY_KEY_P8_BASE64"):
        try:
            decoded = base64.b64decode("".join(values[name].split()), validate=True)
            if not decoded:
                raise ValueError
        except (ValueError, binascii.Error):
            raise ReleaseError(f"Invalid base64 credential: {name}") from None
        values[name] = decoded
    if b"-----BEGIN PRIVATE KEY-----" not in values["APPLE_NOTARY_KEY_P8_BASE64"]:
        raise ReleaseError("Notary API key must be an App Store Connect .p8 private key")
    return values


def run_tool(*args, allow_failure=False):
    # Never print argv or raw tool errors: security import takes a password.
    try:
        result = subprocess.run([str(arg) for arg in args], capture_output=True, text=True)
    except OSError:
        raise ReleaseError(f"Could not run {Path(args[0]).name}") from None
    if result.returncode and not allow_failure:
        raise ReleaseError(f"{Path(args[0]).name} failed (exit {result.returncode})")
    return result


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_download(name, directory):
    dmg = directory / name
    checksum = directory / (name + ".sha256")
    if any(path.is_symlink() or not path.is_file() for path in (dmg, checksum)):
        raise ReleaseError("The development DMG and checksum are required")
    if checksum.stat().st_size > 1024:
        raise ReleaseError("Invalid development DMG checksum file")
    match = re.fullmatch(rf"([0-9a-fA-F]{{64}})[ \t]+\*?{re.escape(name)}\n?", checksum.read_text("ascii"))
    if not match or match[1].lower() != digest(dmg):
        raise ReleaseError("Development DMG checksum mismatch")
    return dmg


@contextmanager
def mounted(dmg, location):
    location.mkdir()
    run_tool("hdiutil", "attach", dmg, "-mountpoint", location, "-nobrowse", "-readonly")
    try:
        yield location
    finally:
        run_tool("hdiutil", "detach", location)


def verify_app_layout(app, version):
    if app.is_symlink() or not app.is_dir():
        raise ReleaseError("Missing Rustle Sync.app in DMG")
    plist = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    expected = {
        "CFBundleIdentifier": "io.github.zhongkechen.rustle-sync",
        "CFBundleVersion": version, "CFBundleShortVersionString": version.split("-")[0],
        "LSMinimumSystemVersion": "11.0", "CFBundleExecutable": "RustleSync",
    }
    if any(plist.get(key) != value for key, value in expected.items()):
        raise ReleaseError("App metadata does not match the release tag or supported platform")
    for name in ("rustle-sync", "RustleSync"):
        binary = app / "Contents/MacOS" / name
        if binary.is_symlink() or not binary.is_file():
            raise ReleaseError(f"Missing app executable: {name}")
        if run_tool("lipo", "-archs", binary).stdout.strip() != "arm64":
            raise ReleaseError(f"Expected Apple Silicon arm64 executable: {name}")


def select_identity(listing, team):
    pattern = r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"Developer ID Application: [^"\n]+ \(' + re.escape(team) + r'\)"\s*$'
    matches = re.findall(pattern, listing, re.MULTILINE)
    if len(matches) != 1:
        raise ReleaseError("Expected one valid Developer ID Application identity for the configured team")
    return matches[0]


@contextmanager
def signing_identity(work, config):
    keychain = work / "release.keychain-db"
    password = secrets.token_hex(32)
    p12 = work / "certificate.p12"
    p12.write_bytes(config.pop("APPLE_DEVELOPER_ID_P12_BASE64"))
    p12.chmod(0o600)
    original = shlex.split(run_tool("security", "list-keychains", "-d", "user").stdout)
    created = False
    try:
        run_tool("security", "create-keychain", "-p", password, keychain)
        created = True
        run_tool("security", "set-keychain-settings", "-lut", "3600", keychain)
        run_tool("security", "unlock-keychain", "-p", password, keychain)
        run_tool("security", "import", p12, "-k", keychain,
                 "-P", config.pop("APPLE_DEVELOPER_ID_P12_PASSWORD"), "-T", "/usr/bin/codesign")
        p12.unlink()
        run_tool("security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:",
                 "-s", "-k", password, keychain)
        listing = run_tool("security", "find-identity", "-v", "-p", "codesigning", keychain).stdout
        yield keychain, select_identity(listing, config["APPLE_DEVELOPER_TEAM_ID"])
    finally:
        if created:
            try:
                run_tool("security", "delete-keychain", keychain)
            finally:
                run_tool("security", "list-keychains", "-d", "user", "-s", *original)


def verify_signature(path, team, *, runtime):
    run_tool("codesign", "--verify", "--strict", path)
    info = run_tool("codesign", "--display", "--verbose=4", path).stderr
    if (not re.search(r"^Authority=Developer ID Application:", info, re.MULTILINE)
            or f"TeamIdentifier={team}" not in info.splitlines()
            or not re.search(r"^Timestamp=.+$", info, re.MULTILINE)):
        raise ReleaseError("Missing expected Developer ID Application signature or secure timestamp")
    if runtime and not re.search(r"^CodeDirectory[^\n]*flags=[^\n]*\bruntime\b", info, re.MULTILINE):
        raise ReleaseError("Executable is not signed with hardened runtime")


def sign_app(app, keychain, identity, team):
    # Sign inside-out; app signing covers the main launcher.
    common = ("codesign", "--force", "--keychain", keychain, "--sign", identity,
              "--options", "runtime", "--timestamp")
    nested = app / "Contents/MacOS/rustle-sync"
    run_tool(*common, nested)
    run_tool(*common, app)
    run_tool("codesign", "--verify", "--deep", "--strict", app)
    for path in (nested, app / "Contents/MacOS/RustleSync", app):
        verify_signature(path, team, runtime=True)


def parse_notary_response(output):
    try:
        response = json.loads(output)
        identifier = str(uuid.UUID(response["id"]))
        status = response["status"]
        if not isinstance(status, str):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ReleaseError("Notary service did not return a valid submission ID and status") from None
    return identifier, status


def notarize(dmg, work, config):
    key = work / "AuthKey.p8"
    key.write_bytes(config.pop("APPLE_NOTARY_KEY_P8_BASE64"))
    key.chmod(0o600)
    auth = ("--key", key, "--key-id", config["APPLE_NOTARY_KEY_ID"],
            "--issuer", config["APPLE_NOTARY_ISSUER_ID"])
    response = run_tool("xcrun", "notarytool", "submit", dmg, *auth, "--wait",
                        "--timeout", "30m", "--output-format", "json", allow_failure=True)
    identifier, status = parse_notary_response(response.stdout)
    print(f"Apple notary submission: {identifier}")
    log = run_tool("xcrun", "notarytool", "log", identifier, *auth, allow_failure=True)
    if log.returncode == 0:
        try:
            issues = json.loads(log.stdout).get("issues") or []
            print(f"Notary log contains {len(issues)} issue(s); inspect submission {identifier} in Apple Developer tooling.")
        except (ValueError, TypeError, AttributeError):
            raise ReleaseError("Apple notarization log could not be parsed") from None
    if response.returncode or status != "Accepted" or log.returncode:
        raise ReleaseError("Apple notarization did not return an accepted result and readable log")
    key.unlink()
    run_tool("xcrun", "stapler", "staple", dmg)
    run_tool("xcrun", "stapler", "validate", dmg)


def verify_finished(dmg, work, version, team):
    verify_signature(dmg, team, runtime=False)
    run_tool("xcrun", "stapler", "validate", dmg)
    run_tool("hdiutil", "verify", dmg)
    run_tool("spctl", "--assess", "--type", "open", "--context", "context:primary-signature", "--verbose=4", dmg)
    with mounted(dmg, work / "final-mount") as volume:
        app = volume / "Rustle Sync.app"
        verify_app_layout(app, version)
        run_tool("codesign", "--verify", "--deep", "--strict", app)
        for path in (app, app / "Contents/MacOS/RustleSync", app / "Contents/MacOS/rustle-sync"):
            verify_signature(path, team, runtime=True)
        assessment = run_tool("spctl", "--assess", "--type", "execute", "--verbose=4", app)
        if "source=Notarized Developer ID" not in assessment.stderr + assessment.stdout:
            raise ReleaseError("Gatekeeper did not report a notarized Developer ID application")
        if run_tool(app / "Contents/MacOS/rustle-sync", "--version").stdout.strip() != f"rustle-sync {version}":
            raise ReleaseError("Signed daemon reports the wrong release version")
        # Run the signed application only after signing/notary credentials have been removed.
        run_tool("bash", HERE / "smoke-app.sh", app)
        print("Signed app passed Gatekeeper and disposable HTTPS startup/shutdown checks.")


def publish_verified(dmg, output, work, name):
    """Expose a complete pair only after final stapling validation."""
    if output.exists() or output.is_symlink():
        raise ReleaseError("Output directory must not exist")
    run_tool("xcrun", "stapler", "validate", dmg)
    ready = work / "ready"
    ready.mkdir()
    target = ready / name
    shutil.copy2(dmg, target)
    (ready / (name + ".sha256")).write_text(f"{digest(target)}  {name}\n", encoding="ascii")
    ready.rename(output)


def prepare_release(tag, download, output, config):
    version = release_version(tag)
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ReleaseError("Release signing must run on Apple Silicon macOS")
    if output.exists() or output.is_symlink():
        raise ReleaseError("Output directory must not exist")
    name = f"rustle-sync-{version}-macos-arm64.dmg"
    development = verify_download(name, download)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rustle-sync-release-", dir=output.parent) as workspace:
        work = Path(workspace)
        stage = work / "stage"
        stage.mkdir()
        with mounted(development, work / "development-mount") as volume:
            app = volume / "Rustle Sync.app"
            verify_app_layout(app, version)
            run_tool("codesign", "--verify", "--deep", "--strict", app)
            run_tool("ditto", app, stage / app.name)
            readme = volume / "README.txt"
            if readme.is_symlink() or not readme.is_file():
                raise ReleaseError("Missing distribution README in development DMG")
            shutil.copy2(readme, stage / readme.name)
        (stage / "Applications").symlink_to("/Applications")
        app = stage / "Rustle Sync.app"
        team = config["APPLE_DEVELOPER_TEAM_ID"]
        dmg = work / name
        with signing_identity(work, config) as (keychain, identity):
            sign_app(app, keychain, identity, team)
            run_tool("hdiutil", "create", "-volname", "Rustle Sync", "-srcfolder", stage, "-format", "UDZO", dmg)
            run_tool("codesign", "--force", "--keychain", keychain, "--sign", identity, "--timestamp", dmg)
            verify_signature(dmg, team, runtime=False)
            notarize(dmg, work, config)
        config.clear()
        verify_finished(dmg, work, version, team)
        publish_verified(dmg, output, work, name)
    print(f"Prepared Developer ID signed and notarized release DMG: {name}")


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        config = read_config(os.environ)
        for name in CONFIG_NAMES:
            os.environ.pop(name, None)
        prepare_release(args.tag, args.input_dir.resolve(), args.output_dir.absolute(), config)
    except ReleaseError as error:
        parser.exit(1, f"macOS release preparation failed: {error}\n")
    except (OSError, ValueError, plistlib.InvalidFileException, KeyboardInterrupt):
        parser.exit(1, "macOS release preparation failed: file/metadata error or interrupted operation\n")


if __name__ == "__main__":
    main()
