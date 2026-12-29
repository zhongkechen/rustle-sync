"""Contract tests for optional hybrid macOS runner routing."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from macos_runner import HOSTED, SELF_HOSTED, choose_runner, idle_runner

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
SCRIPT = Path(__file__).resolve().with_name("macos_runner.py")


def runner(os_="macos", status="online", busy=False, labels=SELF_HOSTED):
    return {
        "os": os_, "status": status, "busy": busy,
        "labels": [{"name": item} for item in labels],
    }


class MacOSRunnerTests(unittest.TestCase):
    def route(self, runners, mode="auto", token="fixture", label=""):
        return choose_runner(mode, "owner/repo", token, label,
                             fetch=lambda repo, token: iter(runners))[0]

    def test_eligible_runner_must_be_online_idle_and_arm64(self):
        for candidate in (
            runner(status="offline"), runner(busy=True), runner(busy=None),
            runner(os_="linux"), runner(labels=["self-hosted", "macOS", "X64"]),
            runner(labels=["macOS", "ARM64"]),
        ):
            with self.subTest(candidate=candidate):
                self.assertEqual(self.route([candidate]), HOSTED)
        self.assertEqual(self.route([runner(busy=True), runner()]), SELF_HOSTED)

    def test_custom_label_and_case_insensitive_matching(self):
        self.assertEqual(self.route([runner()], label="rustle-macos"), HOSTED)
        self.assertEqual(self.route([
            runner(labels=["SELF-HOSTED", "macos", "arm64", "RUSTLE-MACOS"])
        ], label="rustle-macos"), SELF_HOSTED + ["rustle-macos"])

    def test_explicit_modes_and_missing_token(self):
        self.assertEqual(self.route([runner()], token=""), HOSTED)
        self.assertEqual(self.route([runner()], mode="hosted"), HOSTED)
        self.assertEqual(self.route([runner()], mode="invalid"), HOSTED)
        self.assertEqual(self.route([], mode="self-hosted", token=""), SELF_HOSTED)
        self.assertEqual(self.route([], mode="self-hosted", label="rustle-macos"),
                         SELF_HOSTED + ["rustle-macos"])

    def test_inventory_error_falls_back_to_hosted(self):
        for error in (TimeoutError(), HTTPError("https://api.github.com", 403, "", {}, None),
                      ValueError("invalid response"), KeyError("runners")):
            def fail(repo, token):
                raise error
            with self.subTest(error=error):
                self.assertEqual(choose_runner("auto", "owner/repo", "fixture",
                                               fetch=fail)[0], HOSTED)

    def test_api_pagination_and_authentication(self):
        from macos_runner import list_runners
        from io import BytesIO
        with patch("macos_runner.urlopen", side_effect=[
            BytesIO(json.dumps({"runners": [runner(busy=True)] * 100}).encode()),
            BytesIO(json.dumps({"runners": [runner()]}).encode()),
        ]) as request:
            self.assertTrue(idle_runner(list_runners("owner/repo", "fixture"), SELF_HOSTED))
        self.assertEqual(request.call_count, 2)
        req = request.call_args_list[1].args[0]
        self.assertIn("page=2", req.full_url)
        self.assertEqual(req.get_header("Authorization"), "Bearer fixture")
        self.assertNotIn("fixture", req.full_url)

    def test_cli_emits_valid_json_for_both_hosted_and_explicit_self_hosted(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for mode, expected in (("auto", HOSTED), ("self-hosted", SELF_HOSTED)):
                output.write_text("")
                subprocess.run([sys.executable, str(SCRIPT)], check=True,
                               capture_output=True, env={**os.environ,
                               "GITHUB_REPOSITORY": "owner/repo",
                               "GITHUB_OUTPUT": str(output), "MACOS_RUNNER_MODE": mode,
                               "MACOS_RUNNER_READ_TOKEN": "", "MACOS_RUNNER_LABEL": ""})
                self.assertEqual(json.loads(output.read_text().split("=", 1)[1]), expected)

    def test_native_python_setup_does_not_use_hosted_installer_on_self_hosted_mac(self):
        workflow = (WORKFLOWS / "macos-ci.yml").read_text()
        verify = workflow.split("\n  verify:\n", 1)[1].split("\n  dmg:\n", 1)[0]
        installer = verify.split("actions/setup-python@", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: runner.environment == 'github-hosted'", installer)
        self.assertIn("python-version: '3.13'", installer)
        self.assertIn("bash .github/ci/prepare_macos_python.sh", verify)
        script = SCRIPT.with_name("prepare_macos_python.sh").read_text()
        self.assertIn("command -v python3.13", script)
        self.assertIn("install python@3.13", script)
        self.assertIn('sys.version_info[:2] != (3, 13)', script)
        self.assertIn(' -m venv "$venv"', script)
        self.assertIn('"$venv" >> "$GITHUB_PATH"', script)
        subprocess.run(["bash", "-n", str(SCRIPT.with_name("prepare_macos_python.sh"))], check=True)

    def test_macos_ci_routes_native_tests_dmg_and_homebrew_fixture(self):
        self.assertFalse((WORKFLOWS / "homebrew.yml").exists())
        text = (WORKFLOWS / "macos-ci.yml").read_text()
        route = text.split("\n  select-runner:\n")[1].split("\n  verify:\n")[0]
        self.assertIn("github.actor == github.repository_owner", route)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", route)
        self.assertIn("github.event.pull_request.user.login == github.repository_owner", route)
        self.assertIn("github.ref == 'refs/heads/master'", route)
        self.assertIn("if: env.ALLOW_SELF_HOSTED == 'true'", route)
        self.assertIn("runs-on: ubuntu-24.04", route)
        self.assertNotIn("github.event_name == 'release'", route)
        self.assertNotIn("!inputs.dmg_only", route)

        verify = text.split("\n  verify:\n", 1)[1].split("\n  dmg:\n", 1)[0]
        dmg = text.split("\n  dmg:\n", 1)[1].split("\n  verify-dmg:\n", 1)[0]
        fixture = text.split("\n  verify-dmg:\n", 1)[1].split("\n  gate:\n", 1)[0]
        for section in (verify, dmg, fixture):
            self.assertIn("needs: [changes, select-runner]", section)
            self.assertIn('test "$(uname -m)" = arm64', section)
        self.assertIn("fromJSON(needs.select-runner.outputs.labels)", verify)
        self.assertIn("vars.MACOS_RUNNER_MODE == 'self-hosted' && needs.select-runner.outputs.labels", dmg)
        self.assertIn("|| '\"macos-15\"'", dmg)
        self.assertIn("macos-ci-dmg-${{ runner.environment }}", dmg)
        self.assertIn("vars.MACOS_RUNNER_MODE == 'self-hosted' ||", fixture)
        self.assertIn("!contains(fromJSON(needs.changes.outputs.selected), 'verify')", fixture)
        self.assertIn("needs.select-runner.outputs.labels || '\"macos-15\"'", fixture)
        self.assertIn("bash packaging/homebrew/test_verify_dmg.sh", fixture)

    def test_release_uses_self_hosted_macs_and_ubuntu_for_uploads(self):
        release = (WORKFLOWS / "release.yml").read_text()
        self.assertIn("MACOS_RUNNER_MODE: self-hosted", release)
        self.assertIn("MACOS_RUNNER_LABEL: ${{ vars.MACOS_RUNNER_LABEL }}", release)
        self.assertIn("macos: ${{ steps.mac.outputs.labels }}", release)
        self.assertNotIn("macos-15", release)
        self.assertNotIn("MACOS_RUNNER_READ_TOKEN", release)
        for job, prepare in (("gate-macos", "prepare_macos_python.sh"),
                             ("macos-dmg", "prepare_macos_rust.sh"),
                             ("homebrew-prepare", "runner_fixture.py prepare")):
            section = release.split(f"\n  {job}:\n")[1].split("\n\n  ", 1)[0]
            self.assertIn("runs-on: ${{ fromJSON(needs.versions.outputs.macos) }}", section)
            self.assertIn(prepare, section)
            self.assertNotIn(": write", section)
            self.assertNotIn("secrets.", section)
        self.assertIn("runner_fixture.py cleanup", release)
        self.assertIn("always() && steps.fixture.outcome == 'success'", release)
        self.assertIn("needs: macos-dmg\n    runs-on: ubuntu-24.04", release)
        propose = release.split("\n  homebrew-propose:\n", 1)[1].split("\n\n  ", 1)[0]
        self.assertIn("needs: [homebrew-prepare, homebrew-linux]", propose)
        self.assertIn("runs-on: ubuntu-24.04", propose)
        self.assertIn("environment: homebrew-tap", propose)
        self.assertIn("GH_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}", propose)
        self.assertIn("RELEASE_TAG: ${{ github.event.release.tag_name }}", propose)
        for action in ("test-python", "test-rust", "test-peers", "homebrew-prepare"):
            text = (WORKFLOWS.parent / "actions" / action / "action.yml").read_text()
            installer = text.split("actions/setup-python@", 1)[1].split("    - name:", 1)[0]
            self.assertIn("if: runner.environment == 'github-hosted'", installer)
            self.assertNotIn("cargo +stable", text)

    def test_codeql_runner_selection_is_restricted_to_trusted_events(self):
        workflow = (WORKFLOWS / "codeql.yml").read_text()
        route, analyze = workflow.split("\n  select-swift-runner:\n")[1].split("\n  analyze:\n")
        self.assertIn("runs-on: ubuntu-24.04", route)
        self.assertNotIn(": write", route)
        self.assertIn("github.actor == github.repository_owner", route)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", route)
        self.assertIn("github.event.pull_request.user.login == github.repository_owner", route)
        for event in ("push", "workflow_dispatch", "schedule"):
            self.assertIn(f"github.event_name == '{event}'", route)
        self.assertIn("github.ref == 'refs/heads/master'", route)
        self.assertIn("vars.MACOS_RUNNER_MODE != 'hosted'", route)
        self.assertIn("ref: ${{ github.event.pull_request.base.sha || github.sha }}", route)
        self.assertEqual(route.count("if: env.ALLOW_SELF_HOSTED == 'true'"), 2)
        self.assertIn("python3 .github/ci/macos_runner.py", route)
        self.assertIn("vars.MACOS_RUNNER_LABEL", route)
        self.assertIn("== 'auto' && secrets.MACOS_RUNNER_READ_TOKEN", route)
        self.assertIn("""steps.route.outputs.labels || '"macos-15"'""", route)
        self.assertNotIn("MACOS_RUNNER_READ_TOKEN", analyze)
        self.assertNotIn("ref:", analyze)

    def test_codeql_unified_matrix_keeps_only_swift_on_mac(self):
        workflow = (WORKFLOWS / "codeql.yml").read_text()
        self.assertFalse((WORKFLOWS / "codeql-swift.yml").exists())
        self.assertIn('name: "CodeQL Advanced"', workflow)
        self.assertIn("needs: select-swift-runner", workflow)
        self.assertIn("runs-on: ${{ matrix.language == 'swift' && "
                      "fromJSON(needs.select-swift-runner.outputs.labels) || 'ubuntu-latest' }}", workflow)
        self.assertNotIn("uses: ./.github/workflows/macos-runner.yml", workflow)
        self.assertNotIn("runs-on: macos-latest", workflow)
        entries = [line.split(": ", 1)[1] for line in workflow.splitlines()
                   if line.strip().startswith("- language: ")]
        self.assertCountEqual(entries, ["actions", "javascript-typescript", "python", "rust", "swift"])
        for language in entries:
            mode = "autobuild" if language == "swift" else "none"
            self.assertIn(f"- language: {language}\n          build-mode: {mode}", workflow)
        self.assertNotIn("'packaging/macos/**'", workflow)
        self.assertNotIn("'Package.swift'", workflow)
        self.assertIn('category: "/language:${{matrix.language}}"', workflow)
        self.assertIn("security-events: write", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("continue-on-error", workflow)
        toolchain = workflow.split("- name: Select supported Xcode for Swift CodeQL", 1)[1].split("- name: Initialize CodeQL", 1)[0]
        self.assertIn("if: matrix.language == 'swift'", toolchain)
        local, hosted = toolchain.split('if [[ "$RUNNER_ENVIRONMENT" == self-hosted ]]; then')[1].split("else", 1)
        self.assertIn("DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer", local)
        self.assertIn("DEVELOPER_DIR=/Applications/Xcode_26.3.app/Contents/Developer", hosted)
        self.assertIn("arch -x86_64 xcrun swift --version", toolchain)
        self.assertIn("xcrun --sdk macosx --show-sdk-version", toolchain)
        self.assertNotIn("xcode-select --switch", toolchain)
        self.assertIn("if (( ${sdk%%.*} >= 27 )); then", toolchain)
        self.assertIn('>> "$GITHUB_ENV"', toolchain)


if __name__ == "__main__":
    unittest.main()
