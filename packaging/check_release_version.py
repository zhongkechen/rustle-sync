# SPDX-License-Identifier: MPL-2.0
"""Validate all source versions and (optionally) the canonical release event."""

import argparse
import ast
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(
    rf"(?P<base>{NUMBER}\.{NUMBER}\.{NUMBER})(?:-(?P<kind>alpha|beta|rc)\.(?P<number>{NUMBER}))?",
    re.ASCII,
)
MAX_TAG_LENGTH = 128  # Also valid as a GHCR image tag.


def pep440_version(version):
    """Return canonical Python version for a supported SemVer version."""
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    if match is None or len(version) + 1 > MAX_TAG_LENGTH:
        raise ValueError("Expected X.Y.Z or X.Y.Z-{alpha,beta,rc}.N without leading zeroes")
    suffix = {"alpha": "a", "beta": "b", "rc": "rc", None: ""}[match["kind"]]
    return match["base"] + suffix + (match["number"] or "")


def read_python_version(path):
    # Read the source rather than importing the package or executing code.
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    assignments = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id == "__version__" and isinstance(node.ctx, ast.Store)
    ]
    definitions = [
        node for node in tree.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "__version__"
        and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
    ]
    if len(assignments) != 1 or len(definitions) != 1:
        raise ValueError("__init__.py must define one literal __version__ string")
    return definitions[0].value.value


def check_versions(root, *, tag=None, ref=None, prerelease=None):
    with (root / "rust/Cargo.toml").open("rb") as stream:
        rust = tomllib.load(stream)["package"]["version"]
    with (root / "python/pyproject.toml").open("rb") as stream:
        python = tomllib.load(stream)["project"]["version"]
    source = read_python_version(root / "python/rustle_sync/__init__.py")
    expected = pep440_version(rust)
    if python != expected or source != expected:
        raise ValueError("Cargo.toml, pyproject.toml and __init__.py versions do not align")
    if (tag is None) != (ref is None) or (tag is None and prerelease is not None):
        raise ValueError("--tag and --ref must be supplied together; --prerelease requires both")
    if tag is not None:
        if tag != "v" + rust:
            raise ValueError("Release tag does not match the canonical Cargo.toml version")
        if ref != "refs/tags/" + tag:
            raise ValueError("Release ref does not match the release tag")
        if prerelease is not None and prerelease != ("-" in rust):
            raise ValueError("Release prerelease flag does not match the canonical tag")
    return rust, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--ref")
    parser.add_argument("--prerelease", choices=("true", "false"))
    args = parser.parse_args()
    try:
        rust, python = check_versions(
            ROOT, tag=args.tag, ref=args.ref,
            prerelease=None if args.prerelease is None else args.prerelease == "true",
        )
    except (OSError, SyntaxError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Version alignment check failed: {error}\n")
    print(f"Aligned versions: Rust {rust}, Python {python}")


if __name__ == "__main__":
    main()
