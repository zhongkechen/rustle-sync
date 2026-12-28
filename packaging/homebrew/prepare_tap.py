# SPDX-License-Identifier: MPL-2.0
"""Render a pinned stable Homebrew tap update from verified release downloads."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
STABLE_TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", re.ASCII)
REPO = "zhongkechen/rustle-sync"
SHA = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)


def stable_version(tag):
    if not isinstance(tag, str) or len(tag) > 128 or not STABLE_TAG.fullmatch(tag):
        raise ValueError("Homebrew follows stable vX.Y.Z releases only")
    return tag[1:]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_release(release, tag, directory):
    version = stable_version(tag)
    if (release["tag_name"] != tag or release["draft"] is not False
            or release["prerelease"] is not False or not release.get("published_at")):
        raise ValueError("Release must be the requested published, non-prerelease tag")
    dmg_name = f"rustle-sync-{version}-macos-arm64.dmg"
    dmg = directory / dmg_name
    checksum = directory / (dmg_name + ".sha256")
    for path in (dmg, checksum):
        matches = [asset for asset in release["assets"] if asset["name"] == path.name]
        if len(matches) != 1 or matches[0]["state"] != "uploaded":
            raise ValueError(f"Expected exactly one uploaded asset: {path.name}")
        asset = matches[0]
        if path.is_symlink() or not path.is_file() or path.stat().st_size != asset["size"]:
            raise ValueError(f"Missing or incomplete download: {path.name}")
        if asset.get("digest") and asset["digest"] != "sha256:" + sha256(path):
            raise ValueError(f"GitHub asset digest mismatch: {path.name}")
    if checksum.stat().st_size > 1024:
        raise ValueError("Oversized DMG checksum file")
    match = re.fullmatch(
        rf"({SHA.pattern})[ \t]+\*?{re.escape(dmg_name)}\n?",
        checksum.read_text(encoding="ascii"),
    )
    digest = sha256(dmg)
    if not match or match[1].lower() != digest:
        raise ValueError("Released DMG checksum must match the exact downloaded filename and contents")
    return digest


def verify_source(archive, version):
    prefix = f"rustle-sync-{version}/"
    if archive.is_symlink() or not archive.is_file():
        raise ValueError("Expected a downloaded source tarball")
    # Inspect, but never extract, the requested version's GitHub tag archive.
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        by_name = {member.name: member for member in members}
        if len(by_name) != len(members):
            raise ValueError("Duplicate member in source tarball")

        def member(name):
            item = by_name.get(prefix + name)
            if item is None or not item.isfile() or item.size > 2 * 1024 * 1024:
                raise ValueError(f"Missing or invalid source archive member: {name}")
            return tar.extractfile(item).read()

        cargo = tomllib.loads(member("rust/Cargo.toml").decode())
        lock = tomllib.loads(member("rust/Cargo.lock").decode())
        versions = [entry["version"] for entry in lock["package"] if entry["name"] == "rustle-sync"]
        if cargo["package"]["name"] != "rustle-sync" or cargo["package"]["version"] != version or versions != [version]:
            raise ValueError("Source crate/lock version does not match release tag")
        for name in ("resources/assets/index.html", "resources/assets/app.js", "resources/assets/app.css",
                     "resources/assets/link.html", "resources/assets/link.js", "resources/assets/link.css",
                     "resources/tls/ffdhe2048.pem"):
            if not member(name):
                raise ValueError(f"Empty bundled asset: {name}")
        assets = by_name.get(prefix + "rust/assets")
        if assets is None or not assets.issym() or assets.linkname != "../resources/assets":
            raise ValueError("Source archive does not preserve the Rust assets link")
    return sha256(archive)


def prepare(tag, release, downloads, output):
    version = stable_version(tag)
    dmg_digest = verify_release(release, tag, downloads)
    source_digest = verify_source(downloads / f"v{version}.tar.gz", version)
    files = {}
    for template in ("Casks/rustle-sync.rb", "Formula/rustle-sync-cli.rb"):
        content = (HERE / (template + ".in")).read_text(encoding="utf-8")
        content = content.replace("@VERSION@", version).replace("@DMG_SHA256@", dmg_digest).replace(
            "@SOURCE_SHA256@", source_digest)
        if re.search(r"@[A-Z_0-9]+@", content):
            raise ValueError(f"Unresolved template token: {template}")
        files[template] = content
    # Never overwrite an existing tap or previous preparation. Only a fresh output
    # directory is accepted, and validation completes before anything is written.
    output.mkdir(parents=True, exist_ok=False)
    for name, content in files.items():
        path = output / name
        path.parent.mkdir()
        path.write_text(content, encoding="utf-8")
    print(f"Prepared {tag} (DMG SHA-256 {dmg_digest}, source SHA-256 {source_digest}).")
    print("Verify macOS DMG integrity, app code signatures and Homebrew audits before proposing the tap PR.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--release-json", type=Path, required=True)
    parser.add_argument("--downloads", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(args.tag, json.loads(args.release_json.read_text(encoding="utf-8")),
                args.downloads, args.output)
    except (OSError, KeyError, TypeError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"Homebrew preparation failed: {error}\n")


if __name__ == "__main__":
    main()
