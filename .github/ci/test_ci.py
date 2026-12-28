import itertools
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest

from required import check_gate, suites


WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"


class RequiredChecks(unittest.TestCase):
    def test_required_workflows_accept_homebrew_only_and_docs_only_prs(self):
        for name in ("rust-ci", "python-ci", "macos-ci", "homebrew", "codeql"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / f"{name}.yml").read_text()
                trigger = text.split("\n  pull_request:\n", 1)[1].splitlines()
                for line in trigger:
                    if not line.startswith("    "):
                        break
                    self.assertNotRegex(line.strip(), r"^paths(-ignore)?:")

    def test_gate_dependencies(self):
        for workflow, name, jobs in (
            ("rust-ci", "Rust", "unit-tests, rust-compatibility"),
            ("python-ci", "Python", "test, compatibility"),
            ("macos-ci", "macOS", "verify, dmg"),
            ("homebrew", "Homebrew", "offline, verify-dmg"),
        ):
            with self.subTest(workflow=workflow):
                text = (WORKFLOWS / f"{workflow}.yml").read_text()
                gate = text.split("\n  gate:\n", 1)[1]
                self.assertIn(f"name: {name} CI Gate", gate)
                self.assertIn(f"needs: [changes, {jobs}]", gate)
                self.assertIn("if: always() && github.event_name == 'pull_request'", gate)
                self.assertIn("python3 .github/ci/required.py gate", gate)

    def test_paths(self):
        for path, expected in (
            ("README.md", set()),
            ("docs/image.png", set()),
            ("packaging/containers/python.Dockerfile", set()),
            (".github/workflows/linux-release.yml", set()),
            (".github/workflows/homebrew.yml", {"homebrew"}),
            ("packaging/homebrew/verify_dmg.sh", {"homebrew"}),
            ("packaging/homebrew/README.md", {"homebrew"}),
            ("packaging/macos/build-dmg.sh", {"macos"}),
            (".github/workflows/macos-ci.yml", {"macos", "homebrew"}),
            (".github/workflows/release.yml", {"macos", "homebrew"}),
            ("rust/src/lib.rs", {"linux", "macos"}),
            ("python/tests/new\nfile.py", {"linux", "macos"}),
            (".github/ci/required.py", {"linux", "macos", "homebrew"}),
        ):
            with self.subTest(path=path):
                self.assertEqual(suites(path), expected)

    def test_homebrew_workflow_excluded_from_core_push_filters(self):
        for name in ("rust-ci", "python-ci", "macos-ci"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / f"{name}.yml").read_text()
                push = text.split("\n  push:\n", 1)[1].split("\n  pull_request:", 1)[0]
                self.assertIn("      - '.github/workflows/homebrew.yml'", push)

    def test_homebrew_only_full_diff_and_mixed_core_diff(self):
        # Exercise the same CLI and real three-dot diff used by ci-changes.yml.
        script = Path(__file__).resolve().with_name("required.py")
        with TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

            def write(path, value):
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(value)

            def commit(message):
                git("add", ".")
                git("-c", "user.name=CI fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", message)
                return git("rev-parse", "HEAD")

            git("init", "-q")
            write(".github/workflows/homebrew.yml", "old\n")
            write("packaging/homebrew/verify_dmg.sh", "old\n")
            write("rust/src/lib.rs", "old\n")
            base = commit("base")
            write(".github/workflows/homebrew.yml", "new\n")
            write("packaging/homebrew/verify_dmg.sh", "new\n")
            homebrew_head = commit("homebrew only")
            write("rust/src/lib.rs", "new\n")
            mixed_head = commit("mixed core change")
            for head, expected in (
                (homebrew_head, {"homebrew"}),
                (mixed_head, {"homebrew", "linux", "macos"}),
            ):
                for suite in ("linux", "macos", "homebrew"):
                    with self.subTest(head=head, suite=suite):
                        output = root / "output"
                        output.write_text("")
                        subprocess.run(
                            [sys.executable, str(script), suite], cwd=root, check=True,
                            env={**os.environ, "BASE_SHA": base, "HEAD_SHA": head,
                                 "GITHUB_OUTPUT": str(output)}, capture_output=True,
                        )
                        self.assertEqual(output.read_text(),
                                             f"required={str(suite in expected).lower()}\n"
                                             f"macos_required={str('macos' in expected).lower()}\n")

    def test_gate_accepts_only_the_expected_pair(self):
        states = ("success", "skipped", "failure", "cancelled", "abandoned")
        for required, first, second in itertools.product(("true", "false"), states, states):
            with self.subTest(required=required, first=first, second=second):
                needs = {
                    "changes": {"result": "success", "outputs": {"required": required}},
                    "offline": {"result": first},
                    "verify-dmg": {"result": second},
                }
                if first == second == ("success" if required == "true" else "skipped"):
                    check_gate(needs)
                else:
                    with self.assertRaises(SystemExit):
                        check_gate(needs)

    def test_failed_or_missing_selection_blocks_merge(self):
        for result, outputs in (
            ("failure", {"required": "false"}),
            ("cancelled", {}),
            ("success", {}),
            ("success", {"required": "unknown"}),
        ):
            with self.subTest(result=result, outputs=outputs), self.assertRaises(SystemExit):
                check_gate({
                    "changes": {"result": result, "outputs": outputs},
                    "verify": {"result": "skipped"},
                    "dmg": {"result": "skipped"},
                })
