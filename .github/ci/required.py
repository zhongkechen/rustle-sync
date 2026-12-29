"""Select jobs from the full diff and validate the resulting PR job states."""

from fnmatch import fnmatchcase
import json
import os
import subprocess
import sys


# Match repository-relative paths. Keep the push filters broad enough to cover each job.
VERSIONS = {
    "packaging/check_release_version.py", "rust/Cargo.toml",
    "python/pyproject.toml", "python/rustle_sync/__init__.py",
}
RESOURCES = {"resources/assets/**", "resources/sql/**", "resources/tls/**"}
PYTHON = {"python/rustle_sync/**", "python/pyproject.toml", "python/README.md", "python/LICENSE"}
RUST = {"rust/src/**", "rust/assets", "rust/Cargo.toml", "rust/Cargo.lock", "rust/build.rs", "rust/.cargo/**"}
PY_TESTS = PYTHON | VERSIONS | {"python/tests/**", "e2e/**", "resources/**"}
RS_TESTS = RUST | VERSIONS | {"rust/tests/**", "resources/**"}
# Even Rust → Rust uses Python helpers from the installed wheel.
PEERS = RUST | PYTHON | VERSIONS | RESOURCES | {"e2e/**"}
ROUTING = {".github/ci/macos_runner.py"}
DMG = RUST | RESOURCES | {"LICENSE", "packaging/macos/**", ".github/ci/prepare_macos_rust.sh"}
CONTAINER = RESOURCES | {
    ".dockerignore", "packaging/containers/smoke.sh",
    ".github/actions/build-container/**", ".github/actions/publish-container/**",
}

JOBS = {
    "python-ci": {
        "python-tests": PY_TESTS | {".github/actions/test-python/**"},
        "compatibility": PYTHON | VERSIONS | RESOURCES | {
            "e2e/**", "benchmarks/measure_tombstone_import.py", ".github/actions/test-wheel/**",
        },
    },
    "rust-ci": {
        "unit-tests": RS_TESTS | {".github/actions/test-rust/**"},
        "rust-e2e": PEERS | {".github/actions/test-peers/**"},
    },
    "macos-ci": {
        "verify": PY_TESTS | RS_TESTS | PEERS | ROUTING | {
            ".github/ci/prepare_macos_python.sh", ".github/ci/prepare_macos_rust.sh",
        },
        "dmg": DMG | ROUTING,
    },
    "homebrew": {
        "offline": {
            "packaging/homebrew/*.py", "packaging/homebrew/*.sh",
            "packaging/homebrew/Formula/**", "packaging/homebrew/Casks/**",
            ".github/actions/homebrew-*/**", ".github/workflows/macos-ci.yml",
        },
        "verify-dmg": ROUTING | {
            "packaging/homebrew/verify_dmg.sh", "packaging/homebrew/test_verify_dmg.sh",
            ".github/workflows/macos-ci.yml",
        },
    },
    "packaging-ci": {
        "linux-release": RUST | RESOURCES | {
            "LICENSE", "packaging/linux/**", ".github/actions/package-linux/**",
            ".github/workflows/linux-release.yml",
        },
        "container-python": CONTAINER | PYTHON | {
            "packaging/containers/python.Dockerfile", ".github/workflows/container-python.yml",
        },
        "container-rust": CONTAINER | {
            "rust/src/**", "rust/Cargo.toml", "rust/Cargo.lock",
            "packaging/containers/rust.Dockerfile", ".github/workflows/container-rust.yml",
        },
        "pypi": VERSIONS | {
            "python/README.md", "python/LICENSE", ".github/actions/build-python-dist/**",
            ".github/workflows/pypi.yml",
        },
        "crates-io": VERSIONS | {
            "rust/Cargo.lock", "rust/README.md", "rust/LICENSE", ".github/actions/verify-crate/**",
            ".github/workflows/crates-io.yml",
        },
    },
}


def select_jobs(paths):
    paths = set(paths)
    # Runner unit tests aren't inputs to the E2E scenarios. Only the mixed
    # Linux pairs use the native filesystem script.
    scenarios = {p for p in paths if not p.startswith("e2e/tests/")}
    portable = scenarios - {"e2e/linux_root_identity.sh"}
    inputs = {
        "python-tests": paths - {"e2e/linux_root_identity.sh"},
        "verify": paths - {"e2e/linux_root_identity.sh"},
        "compatibility": portable,
        "rust-e2e": scenarios,
    }
    plan = {}
    for workflow, jobs in JOBS.items():
        shared = {".github/ci/required.py", f".github/workflows/{workflow}.yml",
                  ".github/workflows/release.yml"}
        plan[workflow] = [
            job for job, patterns in jobs.items()
            if paths & shared or any(fnmatchcase(path, pattern) for pattern in patterns
                                     for path in inputs.get(job, paths))
        ]
    return plan


def changed_paths(event, base, head):
    # A PR compares against the merge base. Pushes compare the two trees directly.
    # Include both sides of moves and preserve filenames containing newlines.
    revisions = f"{base}...{head}" if event == "pull_request" else f"{base}..{head}"
    diff = subprocess.check_output([
        "git", "diff", "--name-only", "--no-renames", "-z", revisions, "--",
    ])
    return {os.fsdecode(path) for path in diff.split(b"\0") if path}


def check_gate(workflow, needs):
    changes = needs["changes"]
    if changes["result"] != "success":
        raise SystemExit("Could not determine which checks are required")
    try:
        selected = json.loads(changes["outputs"].get("selected", "null"))
    except json.JSONDecodeError as error:
        raise SystemExit("Invalid job selection") from error
    jobs = JOBS[workflow]
    if not isinstance(selected, list) or not set(selected) <= jobs.keys():
        raise SystemExit("Invalid job selection")
    expected = {job: "success" if job in selected else "skipped" for job in jobs}
    results = {key: job["result"] for key, job in needs.items() if key != "changes"}
    if results != expected:
        raise SystemExit(f"Expected {expected}, got {results}")


def main():
    workflow = sys.argv[1]
    if sys.argv[2:] == ["gate"]:
        check_gate(workflow, json.loads(os.environ["NEEDS"]))
        return
    event = os.environ["GITHUB_EVENT_NAME"]
    if event == "workflow_dispatch":
        plan = {name: list(jobs) for name, jobs in JOBS.items()}
    elif event in {"pull_request", "push"}:
        paths = changed_paths(event, os.environ["BASE_SHA"], os.environ["HEAD_SHA"])
        plan = select_jobs(paths)
    else:
        raise SystemExit("Unknown CI event")
    print("Selected jobs", plan)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("selected=" + json.dumps(plan[workflow]), file=output)
        print("macos_required=" + str(bool(plan["macos-ci"])).lower(), file=output)


if __name__ == "__main__":
    main()
