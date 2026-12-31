# SPDX-License-Identifier: MPL-2.0

"""Stage a Rust source package without relying on Windows Git symlinks."""

import argparse
from pathlib import Path
import shutil
import tarfile


ROOT = Path(__file__).resolve().parents[2]
FILES = {
    "src/daemon/storage_schema.sql": "sql/storage-v1.sql",
    "src/ffdhe2048.pem": "tls/ffdhe2048.pem",
}
FILES.update({
    f"src/{name}": f"test-vectors/{name}"
    for name in (
        "advanced-records.json", "availability-v4.json", "native-master-records.json",
        "posix-acl-publication.json", "posix-acl.json", "windows-server-paths.json",
    )
})


def stage(destination):
    rust = ROOT / "rust"
    resources = ROOT / "resources"
    destination.mkdir(parents=True, exist_ok=False)
    for name in ("Cargo.toml", "Cargo.lock", "README.md", "LICENSE"):
        shutil.copyfile(rust / name, destination / name)

    # Windows Git can replace a symlink with a regular file containing its
    # relative target path. Canonical inputs always come from resources/.
    excluded = {Path(name).name for name in FILES}
    shutil.copytree(
        rust / "src", destination / "src",
        ignore=shutil.ignore_patterns(*excluded),
    )
    shutil.copytree(rust / "tests", destination / "tests")
    shutil.copytree(resources / "assets", destination / "assets")
    for name, source in FILES.items():
        shutil.copyfile(resources / source, destination / name)


def verify_package(archive):
    expected = {name: ROOT / "resources" / source for name, source in FILES.items()}
    expected.update({
        f"assets/{path.relative_to(ROOT / 'resources/assets').as_posix()}": path
        for path in (ROOT / "resources/assets").rglob("*") if path.is_file()
    })
    prefix = archive.name.removesuffix(".crate")
    with tarfile.open(archive, "r:gz") as package:
        for name, source in expected.items():
            member = package.getmember(f"{prefix}/{name}")
            if not member.isfile():
                raise ValueError(f"Packaged resource is not a regular file: {name}")
            stream = package.extractfile(member)
            if stream is None or stream.read() != source.read_bytes():
                raise ValueError(f"Packaged resource differs from canonical bytes: {name}")
    print(f"Verified {len(expected)} canonical resources in {archive.name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    source = subparsers.add_parser("stage")
    source.add_argument("destination", type=Path)
    verify = subparsers.add_parser("verify")
    verify.add_argument("archive", type=Path)
    args = parser.parse_args()
    if args.action == "stage":
        stage(args.destination)
    else:
        verify_package(args.archive)
