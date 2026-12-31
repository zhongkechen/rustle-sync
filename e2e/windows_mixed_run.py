#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run the two native Windows mixed-backend E2E directions (matching macOS)."""

import argparse
from pathlib import Path
import subprocess
import sys

from browser_helpers import find_browser
import shutil

PAIRINGS = (("rust", "python"), ("python", "rust"))
ADAPTER = "rustle_adapter:RustleAdapter"
RUNNER = Path(__file__).resolve().with_name("run.py")


def mixed_commands(runner_python, rust_cli, python_cli, report_dir):
    """Keep executable paths as individual arguments, not a shell string."""
    commands = []
    paths = {"rust": str(rust_cli), "python": str(python_cli)}
    for target, peer in PAIRINGS:
        report = report_dir / f"e2e-{target}-to-{peer}.json"
        commands.append([str(runner_python), str(RUNNER), "--jobs", "2", "--verbose", "--profile", "all",
                         "--target-adapter", ADAPTER, "--peer-adapter", ADAPTER,
                         "--target-command", paths[target], "--peer-command", paths[peer],
                         "--report-json", str(report)])
    return commands


def native_executable(path):
    # Verify the resolved executable, but invoke the original absolute
    # venv path so a symlinked Python retains its pyvenv.cfg context.
    path = path.absolute()
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or path.suffix.lower() != ".exe":
        raise ValueError("Expected a native Windows executable")
    with resolved.open("rb") as binary:
        dos = binary.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError("Expected a PE executable")
        offset = int.from_bytes(dos[60:64], "little")
        if not 64 <= offset <= resolved.stat().st_size - 6:
            raise ValueError("Invalid PE header")
        binary.seek(offset)
        if binary.read(6) != b"PE\0\0\x64\x86":
            raise ValueError("Expected an AMD64 Windows executable")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-exe", type=Path, required=True, help="Installed Rust executable")
    parser.add_argument("--python-venv", type=Path, required=True, help="Installed wheel's dedicated venv")
    parser.add_argument("--report-dir", type=Path, required=True, help="New output directory")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.error("This entry point requires native Windows")
    try:
        rust = native_executable(args.rust_exe)
        runner_python = native_executable(args.python_venv / "Scripts/python.exe")
        python = native_executable(args.python_venv / "Scripts/rustle-sync.exe")
        if rust.resolve() == python.resolve() or not (args.python_venv / "pyvenv.cfg").is_file():
            raise ValueError("Use distinct installed Rust and Python artifacts")
        if not shutil.which("node") or not find_browser():
            raise ValueError("Node and Chromium, Chrome or Edge are required")
        report_dir = args.report_dir.resolve()
        report_dir.mkdir(parents=True, exist_ok=False)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    # Probe the actual installed commands before requesting a full suite.
    # Runtime-disabled bootstrap artifacts must fail the real tests; this
    # preflight never claims native daemon functionality.
    for exe in (rust, python):
        subprocess.run([str(exe), "--version"], check=True, timeout=30)
    failures = False
    for (target, peer), cmd in zip(PAIRINGS, mixed_commands(runner_python, rust, python, report_dir)):
        print(f"Windows E2E / {target} -> {peer}", flush=True)
        try:
            status = subprocess.run(cmd, check=False).returncode
        except OSError as error:
            print(f"Could not start {target} -> {peer}: {error.__class__.__name__}", file=sys.stderr)
            status = 1
        report = report_dir / f"e2e-{target}-to-{peer}.json"
        if status or not report.is_file():
            failures = True
    return int(failures)


if __name__ == "__main__":
    raise SystemExit(main())
