# SPDX-License-Identifier: MPL-2.0
"""Reserve a clean Homebrew installation for a self-hosted release job."""

import os
from pathlib import Path
import platform
import subprocess
import sys

TAP = "rustle-ci/packaging"
FORMULA = f"{TAP}/rustle-sync-cli"
CASK = f"{TAP}/rustle-sync"
DATA = ("etc/rustle-sync-cli", "var/rustle-sync-cli", "var/log/rustle-sync-cli.log")


def brew_path(option):
    return Path(subprocess.check_output(["brew", option], text=True).strip())


def present(path):
    return path.exists() or path.is_symlink()


def reservation(prefix):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "self-hosted"
            or os.environ.get("GITHUB_EVENT_NAME") != "release"
            or platform.system() != "Darwin" or platform.machine() != "arm64"):
        raise RuntimeError("Expected a self-hosted Apple Silicon release job")
    owner = str(Path(os.environ["RUNNER_TEMP"]).resolve()) + "/" + os.environ["GITHUB_RUN_ID"]
    return prefix / "var/.rustle-sync-release", owner


def require_reserved(prefix):
    lock, owner = reservation(prefix)
    if lock.is_symlink() or not lock.is_file() or lock.read_text() != owner:
        raise RuntimeError("No Homebrew fixture reserved by this release")
    return lock


def prepare(prefix, tap):
    # The two runner processes may share one Homebrew prefix.
    lock, owner = reservation(prefix)
    with lock.open("x") as stream:
        stream.write(owner)
    try:
        paths = [tap, Path.home() / "Library/LaunchAgents/homebrew.mxcl.rustle-sync-cli.plist",
                 Path("/Library/LaunchDaemons/homebrew.mxcl.rustle-sync-cli.plist"),
                 Path("/Applications/Rustle Sync.app"), Path.home() / "Applications/Rustle Sync.app"]
        paths.extend(prefix / name for name in (
            *DATA, "bin/rustle-sync", "Cellar/rustle-sync-cli", "opt/rustle-sync-cli",
            "Caskroom/rustle-sync",
        ))
        for path in paths:
            if present(path):
                raise RuntimeError(f"Refusing to use existing Homebrew fixture path {path}")
    except BaseException:
        lock.unlink()
        raise


def cleanup(prefix, tap):
    lock = require_reserved(prefix)
    # Leave the lock in place on cleanup failure for manual inspection.
    if present(prefix / "Caskroom/rustle-sync"):
        subprocess.run(["brew", "uninstall", "--cask", CASK], check=True)
    if present(prefix / "Cellar/rustle-sync-cli"):
        subprocess.run(["brew", "uninstall", "--formula", FORMULA], check=True)
    if present(tap):
        subprocess.run(["brew", "untap", TAP], check=True)
    # Preserve test data until the runner clears this job's temporary directory.
    for name in DATA:
        path = prefix / name
        if present(path):
            dest = Path(os.environ["RUNNER_TEMP"]) / "homebrew-fixture" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            path.rename(dest)
    lock.unlink()


if __name__ == "__main__":
    prefix = brew_path("--prefix")
    tap = brew_path("--repository") / "Library/Taps/rustle-ci/homebrew-packaging"
    {"prepare": prepare, "cleanup": cleanup}[sys.argv[1]](prefix, tap)
