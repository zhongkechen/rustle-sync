"""Select PR checks from the full diff and validate the resulting job states."""

import json
import os
import subprocess
import sys


def suites(path):
    selected = set()
    if path.startswith(("packaging/homebrew/", ".github/ci/")) or path in {
        ".github/workflows/homebrew.yml",
        ".github/workflows/ci-changes.yml",
        ".github/workflows/macos-ci.yml",
        ".github/workflows/release.yml",
    }:
        selected.add("homebrew")

    # Keep the PR exclusions aligned with the push filters in the CI workflows.
    if (
        path.endswith(".md")
        or path.startswith((
            "docs/", ".github/ISSUE_TEMPLATE/", "packaging/homebrew/",
            "packaging/linux/", "packaging/containers/",
        ))
        or path in {
            ".github/workflows/homebrew.yml",
            ".github/workflows/linux-release.yml",
            ".github/workflows/crates-io.yml",
            ".github/workflows/pypi.yml",
        }
        or (path.startswith(".github/workflows/container-") and path.endswith(".yml"))
    ):
        return selected

    selected.add("macos")
    if not (
        path.startswith("packaging/macos/")
        or path == ".github/workflows/release.yml"
        or (path.startswith(".github/workflows/macos-") and path.endswith(".yml"))
    ):
        selected.add("linux")
    return selected


def changed_suites(base, head):
    # Include both sides of moves and preserve filenames containing newlines.
    diff = subprocess.check_output([
        "git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}", "--",
    ])
    selected = set()
    for path in diff.split(b"\0"):
        if path:
            selected.update(suites(os.fsdecode(path)))
    return selected


def check_gate(needs):
    changes = needs["changes"]
    required = changes["outputs"].get("required")
    expected = {"true": "success", "false": "skipped"}.get(required)
    results = {key: job["result"] for key, job in needs.items() if key != "changes"}
    if changes["result"] != "success" or expected is None:
        raise SystemExit("Could not determine which checks are required")
    if len(results) != 2 or any(result != expected for result in results.values()):
        raise SystemExit(f"Expected {expected} for each job, got {results}")


if __name__ == "__main__":
    if sys.argv[1] == "gate":
        check_gate(json.loads(os.environ["NEEDS"]))
    elif sys.argv[1] in {"linux", "macos", "homebrew"}:
        selected = changed_suites(os.environ["BASE_SHA"], os.environ["HEAD_SHA"])
        print("Selected suites", sorted(selected))
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("required=" + str(sys.argv[1] in selected).lower(), file=output)
            print("macos_required=" + str("macos" in selected).lower(), file=output)
    else:
        raise SystemExit("Unknown CI suite")
