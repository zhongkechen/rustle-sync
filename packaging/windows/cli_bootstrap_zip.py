# SPDX-License-Identifier: MPL-2.0

"""Build and inspect a development-only Windows CLI ZIP, never a release."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import zipfile


ROOT = Path(__file__).resolve().parents[2]
DEVELOPMENT_NOTICE = b"""Rustle Sync Windows x64 development CLI bootstrap
=================================================

NOT AN INSTALLER OR PRODUCTION RELEASE.
This executable supports only help, version and startup configuration
inspection. Native Windows daemon, CLI transfer, Hub, migrate and decrypt
operations are not available. Do not use it with real synchronization state.

The archive is assembled locally for development and PR verification. It
does not install, sign, timestamp, upload, publish or modify PATH. A future
public Windows release must use the complete verified runtime, Authenticode
signing and timestamping, and a separate clean-machine installation test.
The SHA-256 sidecar detects corruption; it is not a publisher signature.

See the enclosed MPL-2.0 LICENSE.
"""
EXE = "rustle-sync.exe"
LICENSE = "LICENSE"
NOTICE = "DEVELOPMENT-BOOTSTRAP.txt"
MANIFEST = "manifest.json"


def digest(data):
    return sha256(data).hexdigest()


def source_version(*, tag=None, ref=None, prerelease=None):
    # Reuse the same source/tag alignment checks as other release tooling.
    check = runpy.run_path(str(ROOT / "packaging/check_release_version.py"))
    version, _ = check["check_versions"](ROOT, tag=tag, ref=ref, prerelease=prerelease)
    return version


def archive_name(version):
    # Validate versions even for the unit-level archive helpers.
    check = runpy.run_path(str(ROOT / "packaging/check_release_version.py"))
    check["pep440_version"](version)
    return f"rustle-sync-{version}-windows-x64-cli-development-bootstrap.zip"


def validate_pe(data):
    """Require a structurally plausible executable PE32+ AMD64 image."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Missing DOS executable header")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset < 64 or offset + 24 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        raise ValueError("Missing or truncated PE header")
    machine, sections, _, _, _, optional_size, flags = struct.unpack_from(
        "<HHIIIHH", data, offset + 4
    )
    optional = offset + 24
    if (
        machine != 0x8664
        or sections == 0
        or optional_size < 112
        or optional + optional_size + sections * 40 > len(data)
        or struct.unpack_from("<H", data, optional)[0] != 0x20B
        or not flags & 0x0002
        or flags & 0x2000
    ):
        raise ValueError("Not a Windows AMD64 PE32+ executable")


def manifest_for(payload, version):
    return (json.dumps({
        "schema": 1,
        "kind": "development-bootstrap",
        "runtime_supported": False,
        "version": version,
        "target": "x86_64-pc-windows-msvc",
        "resource_scope": (
            "Inspection executable only; canonical dashboard, SQLite schema, TLS "
            "parameters and vectors are separately verified in the staged source crate."
        ),
        "files": {name: digest(content) for name, content in payload.items()},
    }, sort_keys=True, indent=2) + "\n").encode("utf-8")


def archive_bytes(binary, license_bytes, version):
    validate_pe(binary)
    archive_name(version)
    if not license_bytes:
        raise ValueError("Missing license")
    payload = {EXE: binary, LICENSE: license_bytes, NOTICE: DEVELOPMENT_NOTICE}
    members = {**payload, MANIFEST: manifest_for(payload, version)}
    buffer = BytesIO()
    # No wall clock, source paths, inherited file modes, or deflate-version
    # differences. The same input executable and license produce the same ZIP.
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_STORED) as package:
        for name, content in sorted(members.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | (0o755 if name == EXE else 0o644)) << 16
            package.writestr(entry, content)
    return buffer.getvalue()


def checksum_line(binary, name):
    return f"{digest(binary)}  {name}\n".encode("ascii")


def write_archive(directory, binary, license_bytes, version):
    name = archive_name(version)
    archive = archive_bytes(binary, license_bytes, version)
    # Development output directories must be disposable, and no existing
    # artifact or checksum may be replaced.
    directory.mkdir(parents=True, exist_ok=False)
    path = directory / name
    with path.open("xb") as stream:
        stream.write(archive)
    with path.with_suffix(".zip.sha256").open("xb") as stream:
        stream.write(checksum_line(archive, name))
    return path


def verify_archive(path, binary, license_bytes, version):
    if path.name != archive_name(version):
        raise ValueError("ZIP name does not match source version and bootstrap target")
    data = path.read_bytes()
    if path.with_suffix(".zip.sha256").read_bytes() != checksum_line(data, path.name):
        raise ValueError("ZIP SHA-256 checksum mismatch")
    expected = {EXE: binary, LICENSE: license_bytes, NOTICE: DEVELOPMENT_NOTICE}
    expected[MANIFEST] = manifest_for(expected.copy(), version)
    # Reject any unexpected or duplicate names before accessing members. Never
    # call extractall; the sole runnable file will be written to a fixed path.
    with zipfile.ZipFile(BytesIO(data)) as package:
        if package.namelist() != sorted(expected):
            raise ValueError("Unexpected or duplicate ZIP members")
        for name, content in expected.items():
            if package.read(name) != content:
                raise ValueError(f"ZIP member differs from expected bytes: {name}")
        validate_pe(package.read(EXE))
        extracted = package.read(EXE)
    if data != archive_bytes(binary, license_bytes, version):
        raise ValueError("ZIP is not in the deterministic bootstrap format")
    return extracted


def windows_runtime_environment(environ):
    # Windows environment names are case-insensitive; CPython normalizes
    # os.environ keys to uppercase, but an ordinary dict is case-sensitive.
    env = {name.upper(): value for name, value in environ.items()}
    system_root = Path(env["SYSTEMROOT"])
    env["PATH"] = os.pathsep.join((str(system_root / "System32"), str(system_root)))
    env.pop("OPENSSL_CONF", None)
    env.pop("OPENSSL_MODULES", None)
    return env


def check_executable(binary, version):
    """Use the real Windows executable and reject an actual runtime-enabled binary."""
    with TemporaryDirectory(prefix="rustle-zip-check-") as temp:
        root = Path(temp)
        exe = root / EXE
        exe.write_bytes(binary)

        env = os.environ.copy()
        if os.name == "nt":
            env = windows_runtime_environment(env)

        def run(*args):
            return subprocess.run(
                [str(exe), *args], cwd=root, env=env, capture_output=True, text=True,
                timeout=20, check=False,
            )

        result = run("--version")
        if result.returncode != 0 or result.stdout.strip() != f"rustle-sync {version}":
            raise ValueError("Executable version differs from aligned source version")
        result = run("--help")
        if result.returncode != 0 or any(name not in result.stdout for name in
                                        ("serve", "hub", "cli", "migrate", "decrypt")):
            raise ValueError("Bootstrap executable is missing expected CLI help")
        for command in ("serve", "hub", "cli", "migrate", "decrypt"):
            result = run(command, "--help")
            if (result.returncode != 0 or "Usage:" not in result.stdout
                    or command not in result.stdout or result.stderr):
                raise ValueError(f"Bootstrap {command} help is unavailable")
        result = run("serve", "--print-config")
        if result.returncode != 0 or json.loads(result.stdout) != {}:
            raise ValueError("Bootstrap executable failed non-mutating config inspection")
        # A runtime-enabled binary is intentionally not eligible for this
        # development artifact. The missing config also prevents startup.
        for args in (
            ("serve", "--storage", "state", "--config", "missing.json"),
            ("hub",),
            ("cli", "--peer", "127.0.0.1:1", "--key-file", "missing.key", "list"),
            ("migrate", "missing-source", "output"),
            ("decrypt", "--key-file", "missing.key", "db", "folder", "output"),
        ):
            result = run(*args)
            if (result.returncode != 1 or
                    "Native Windows sync operations are not supported yet" not in result.stderr
                    or result.stdout):
                raise ValueError(f"Executable did not explicitly refuse Windows {args[0]}")
        if sorted(item.name for item in root.iterdir()) != [EXE]:
            raise ValueError("Inspection unexpectedly modified the extracted directory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Built MSVC bootstrap executable")
    parser.add_argument("directory", type=Path, help="New development artifact directory")
    parser.add_argument("--tag")
    parser.add_argument("--ref")
    parser.add_argument("--prerelease", choices=("true", "false"))
    args = parser.parse_args()
    try:
        # This tool is not a tag/release job. Optional tag arguments only
        # check coherence of release naming for development validation.
        if os.environ.get("GITHUB_REF", "").startswith("refs/tags/"):
            raise ValueError("Development bootstrap packaging must not run in a tag workflow")
        version = source_version(
            tag=args.tag, ref=args.ref,
            prerelease=None if args.prerelease is None else args.prerelease == "true",
        )
        if os.name != "nt":
            raise ValueError("Actual bootstrap ZIP validation needs native Windows")
        binary = args.binary.read_bytes()
        validate_pe(binary)
        check_executable(binary, version)
        license_bytes = (ROOT / "rust/LICENSE").read_bytes()
        output = write_archive(args.directory, binary, license_bytes, version)
        extracted = verify_archive(output, binary, license_bytes, version)
        check_executable(extracted, version)
        print(f"Verified reproducible development bootstrap only: {output.name}")
        print(output.with_suffix(".zip.sha256").read_text(encoding="ascii").strip())
    except (ValueError, OSError, subprocess.TimeoutExpired, zipfile.BadZipFile) as error:
        parser.exit(1, f"Development ZIP validation failed: {error}\n")


if __name__ == "__main__":
    main()
