import itertools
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

    def test_gate_accepts_only_the_expected_pair(self):
        states = ("success", "skipped", "failure", "cancelled")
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
