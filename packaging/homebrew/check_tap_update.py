# SPDX-License-Identifier: MPL-2.0
"""Refuse a downgrade, an unrecognized definition, or a changed same-version asset."""

import argparse
from pathlib import Path
import re

from prepare_tap import stable_version

FILES = {
    "Casks/rustle-sync.rb": r'^  version "(\d+\.\d+\.\d+)"$',
    "Formula/rustle-sync-cli.rb": r'^  url "https://github\.com/zhongkechen/rustle-sync/archive/refs/tags/v(\d+\.\d+\.\d+)\.tar\.gz"$',
}


def version_tuple(version):
    return tuple(map(int, stable_version("v" + version).split(".")))


def check(tag, current, prepared):
    wanted = version_tuple(stable_version(tag))
    for name, pattern in FILES.items():
        new = prepared / name
        old = current / name
        if new.is_symlink() or not new.is_file():
            raise ValueError(f"Missing prepared definition: {name}")
        new_text = new.read_text(encoding="utf-8")
        if old.parent.is_symlink() or old.is_symlink():
            raise ValueError(f"Refusing to replace a symlink: {name}")
        def version(text):
            matches = re.findall(pattern, text, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError(f"Unrecognized stable version: {name}")
            return version_tuple(matches[0])
        if version(new_text) != wanted:
            raise ValueError(f"Prepared definition has unexpected release version: {name}")
        if old.exists():
            old_text = old.read_text(encoding="utf-8")
            existing = version(old_text)
            if existing > wanted:
                raise ValueError(f"Refusing to downgrade {name}")
            if existing == wanted and old_text != new_text:
                raise ValueError(f"Refusing to change an already pinned definition for {tag}: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--current", type=Path, required=True)
    parser.add_argument("--prepared", type=Path, required=True)
    args = parser.parse_args()
    try:
        check(args.tag, args.current, args.prepared)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Tap update refused: {error}\n")


if __name__ == "__main__":
    main()
