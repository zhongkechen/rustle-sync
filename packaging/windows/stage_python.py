# SPDX-License-Identifier: MPL-2.0

"""Stage Python packaging inputs without relying on Git symlink support."""

import argparse
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[2]


def stage(destination):
    destination.mkdir(parents=True, exist_ok=False)
    source = ROOT / "python"
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copyfile(source / name, destination / name)

    # Git on Windows may check out symlinks as small regular files containing
    # their target paths. Copy the canonical resources instead, always.
    package = destination / "rustle_sync"
    resources = ROOT / "resources"
    shutil.copytree(
        source / "rustle_sync", package,
        ignore=shutil.ignore_patterns("assets", "state_schema.sql", "ffdhe2048.pem", "__pycache__"),
    )
    shutil.copytree(resources / "assets", package / "assets")
    shutil.copyfile(resources / "sql/storage-v1.sql", package / "state_schema.sql")
    shutil.copyfile(resources / "tls/ffdhe2048.pem", package / "ffdhe2048.pem")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New staging directory")
    stage(parser.parse_args().destination)
