from fnmatch import fnmatchcase
import itertools
import json
import re
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest

from required import JOBS, check_gate, select_jobs


WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"


class RequiredChecks(unittest.TestCase):
    def test_required_workflows_accept_homebrew_only_and_docs_only_prs(self):
        for name in (*JOBS, "codeql"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / f"{name}.yml").read_text()
                trigger = text.split("\n  pull_request:\n", 1)[1].splitlines()
                for line in trigger:
                    if not line.startswith("    "):
                        break
                    self.assertNotRegex(line.strip(), r"^paths(-ignore)?:")

    def test_gate_dependencies(self):
        for workflow, name, jobs in (
            ("rust-ci", "Rust", "unit-tests, rust-e2e, protected-storage-contract"),
            ("python-ci", "Python", "python-tests, compatibility"),
            ("macos-ci", "macOS", "verify, dmg, verify-dmg"),
            ("packaging-ci", "Packaging",
             "linux-release, container-python, container-rust, pypi, crates-io, homebrew-offline"),
        ):
            with self.subTest(workflow=workflow):
                text = (WORKFLOWS / f"{workflow}.yml").read_text()
                gate = text.split("\n  gate:\n", 1)[1]
                self.assertIn(f"name: {name} CI Gate", gate)
                self.assertIn(f"needs: [changes, {jobs}]", gate)
                self.assertIn("if: always() && github.event_name == 'pull_request'", gate)
                self.assertIn(f"python3 .github/ci/required.py {workflow} gate", gate)
                for job in JOBS[workflow]:
                    section = text.split(f"\n  {job}:\n", 1)[1].split("    steps:", 1)[0]
                    self.assertIn(f"contains(fromJSON(needs.changes.outputs.selected), '{job}')", section)

    def test_paths(self):
        for path, expected in (
            ("README.md", set()),
            ("docs/image.png", set()),
            ("packaging/containers/python.Dockerfile", {"container-python"}),
            ("packaging/containers/rust.Dockerfile", {"container-rust"}),
            (".github/actions/package-linux/action.yml", {"linux-release"}),
            ("packaging/homebrew/verify_dmg.sh", {"homebrew-offline", "verify-dmg"}),
            ("packaging/homebrew/prepare_tap.py", {"homebrew-offline"}),
            (".github/actions/homebrew-offline/action.yml", {"homebrew-offline"}),
            ("packaging/homebrew/README.md", set()),
            ("packaging/macos/build-dmg.sh", {"dmg"}),
            (".github/workflows/macos-ci.yml", {"verify", "dmg", "verify-dmg"}),
            ("rust/src/lib.rs", {"unit-tests", "rust-e2e", "protected-storage-contract", "verify", "dmg", "container-rust", "linux-release"}),
            ("python/tests/new\nfile.py", {"python-tests", "verify"}),
            ("rust/tests/example.rs", {"unit-tests", "verify"}),
            ("python/rustle_sync/client.py", {"python-tests", "compatibility", "rust-e2e", "verify",
                                              "container-python"}),
            ("resources/assets/app.js", {"python-tests", "compatibility", "unit-tests",
                                         "rust-e2e", "verify", "dmg", "linux-release",
                                         "container-python", "container-rust"}),
            ("resources/test-vectors/example.json", {"python-tests", "unit-tests", "verify"}),
            ("e2e/tests/test_runner.py", {"python-tests", "verify"}),
            ("e2e/linux_root_identity.sh", {"rust-e2e"}),
            ("benchmarks/measure_tombstone_import.py", {"compatibility"}),
            (".github/actions/test-wheel/action.yml", {"compatibility"}),
            (".github/ci/prepare_macos_rust.sh", {"verify", "dmg"}),
        ):
            with self.subTest(path=path):
                self.assertEqual(set().union(*select_jobs([path]).values()), expected)
        for path in (".github/workflows/release.yml", ".github/ci/required.py"):
            self.assertEqual(select_jobs([path]), {k: list(v) for k, v in JOBS.items()})

    def test_push_filters_cover_job_inputs(self):
        for name in JOBS:
            text = (WORKFLOWS / f"{name}.yml").read_text()
            push = text.split("  push:\n")[1].split("  pull_request:")[0]
            patterns = re.findall(r"      - '(.+)'", push)
            for path in set.union(*JOBS[name].values()) | {
                ".github/ci/required.py", f".github/workflows/{name}.yml", ".github/workflows/release.yml",
            }:
                self.assertTrue(any(fnmatchcase(path, item) for item in patterns), (name, path))
        for retired in (
            "homebrew.yml", "linux-release.yml", "pypi.yml", "crates-io.yml",
            "container-python.yml", "container-rust.yml",
        ):
            self.assertFalse((WORKFLOWS / retired).exists())

    def test_flat_workflows_and_release_dependencies(self):
        for workflow in (*JOBS, "release"):
            text = (WORKFLOWS / f"{workflow}.yml").read_text()
            self.assertNotIn("workflow_call:", text)
            self.assertNotIn("uses: ./.github/workflows/", text)
        release = (WORKFLOWS / "release.yml").read_text()
        self.assertIn("release:\n    types: [published]", release)
        for job, needs in (
            ("gate-linux", "versions"), ("gate-macos", "versions"),
            ("linux-build", "gate-linux"), ("linux-publish", "linux-build"),
            ("macos-dmg", "[versions, gate-macos]"), ("macos-publish", "macos-dmg"),
            ("homebrew-offline", "macos-publish"), ("homebrew-prepare", "[versions, homebrew-offline]"),
            ("homebrew-linux", "homebrew-prepare"), ("homebrew-propose", "[homebrew-prepare, homebrew-linux]"),
            ("crates-verify", "gate-linux"), ("crates-publish", "crates-verify"),
            ("pypi-build", "gate-linux"), ("pypi-publish", "[gate-linux, pypi-build]"),
            ("container-python-build", "gate-linux"), ("container-rust-build", "gate-linux"),
            ("container-python-publish", "container-python-build"),
            ("container-rust-publish", "container-rust-build"),
        ):
            section = release.split(f"\n  {job}:\n")[1].split("    steps:", 1)[0]
            self.assertIn(f"    needs: {needs}\n", section)
        self.assertIn("if: ${{ !github.event.release.prerelease }}", release)

    def test_packaging_pr_owns_checks_without_publishing(self):
        pr = (WORKFLOWS / "packaging-ci.yml").read_text()
        release = (WORKFLOWS / "release.yml").read_text()
        self.assertIn("  push:", pr)
        self.assertIn("  workflow_dispatch:", pr)
        self.assertIn("\npermissions:\n  contents: read\n", pr)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", pr)
        self.assertNotIn("secrets.", pr)
        for job_name in ("changes", *JOBS["packaging-ci"], "gate"):
            section = pr.split(f"\n  {job_name}:\n", 1)[1].split("\n\n  ", 1)[0]
            self.assertNotIn(": write", section)
            self.assertNotIn("publish-container", section)
        for name, action in (
            ("container-python", "build-container"), ("container-rust", "build-container"),
            ("linux-release", "package-linux"), ("pypi", "build-python-dist"),
            ("crates-io", "verify-crate"), ("homebrew-offline", "homebrew-offline"),
        ):
            job = pr.split(f"\n  {name}:\n", 1)[1].split("\n\n", 1)[0]
            for source in (job, release):
                self.assertIn(f"      - uses: ./.github/actions/{action}", source.splitlines())
            if name == "homebrew-offline":
                offline_action = (WORKFLOWS.parent / "actions" / "homebrew-offline/action.yml").read_text()
                self.assertIn('brew style "$tap/Casks/rustle-sync.rb" "$tap/Formula/rustle-sync-cli.rb"',
                              offline_action)
            if name == "linux-release":
                self.assertEqual(re.findall(r"arch: (\w+)}", job), ["x86_64", "aarch64"])
            if not name.startswith("container-"):
                continue
            impl = name.split("-")[1]
            self.assertIn(f"implementation: {impl}", job)
            self.assertEqual(re.findall(r"- arch: (\w+)", job), ["amd64", "arm64"])
            publish = pr.split(f"\n  {name}-publish:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn(f"    needs: {name}\n", publish)
            self.assertIn("    if: github.event_name == 'push' && github.ref == 'refs/heads/master'\n", publish)
            self.assertIn("      packages: write\n", publish)
            self.assertIn("      - uses: ./.github/actions/publish-container", publish.splitlines())
            self.assertIn(f"          implementation: {impl}", publish.splitlines())

    def test_packaging_selection_and_gate(self):
        jobs = JOBS["packaging-ci"]
        for paths, expected in (
            (["docs/guide.md", "python/tests/new.py", "rust/tests/foo.rs", "resources/test-vectors/a.json"], set()),
            (["packaging/linux/README.md"], {"linux-release"}),
            (["packaging/containers/smoke.sh"], {"container-python", "container-rust"}),
            (["rust/Cargo.lock"], {"crates-io", "container-rust", "linux-release"}),
            (["python/pyproject.toml"], {"crates-io", "pypi", "container-python"}),
            (["packaging/check_release_version.py"], {"crates-io", "pypi"}),
            ([".github/actions/build-python-dist/action.yml", "rust/README.md"], {"pypi", "crates-io"}),
            ([".github/actions/verify-crate/action.yml"], {"crates-io"}),
            (["packaging/homebrew/prepare_tap.py"], {"homebrew-offline"}),
            ([".github/actions/homebrew-offline/action.yml"], {"homebrew-offline"}),
            ([".github/workflows/packaging-ci.yml"], set(jobs)),
        ):
            with self.subTest(paths=paths):
                selected = select_jobs(paths)["packaging-ci"]
                self.assertEqual(set(selected), expected)
                needs = {job: {"result": "success" if job in expected else "skipped"} for job in jobs}
                needs["changes"] = {"result": "success", "outputs": {"selected": json.dumps(selected)}}
                check_gate("packaging-ci", needs)
                for job in jobs:
                    for result in ("success", "skipped", "failure", "cancelled"):
                        if result != needs[job]["result"]:
                            with self.assertRaises(SystemExit):
                                check_gate("packaging-ci", {**needs, job: {"result": result}})
                    with self.assertRaises(SystemExit):
                        check_gate("packaging-ci", {k: v for k, v in needs.items() if k != job})

    def test_image_names(self):
        actions = WORKFLOWS.parent / "actions"
        build = (actions / "build-container/action.yml").read_text()
        publish = (actions / "publish-container/action.yml").read_text()
        self.assertIn("name: image-${{ inputs.implementation }}-${{ inputs.arch }}", build)
        self.assertIn('io.github.zhongkechen.rustle-sync.implementation', build)
        self.assertIn('bash packaging/containers/smoke.sh "$image" "$IMPLEMENTATION"', build)
        self.assertIn("pattern: image-${{ inputs.implementation }}-*", publish)
        self.assertIn("images/image-$IMPLEMENTATION-$arch/image.tar.gz", publish)
        self.assertEqual(publish.count('io.github.zhongkechen.rustle-sync.implementation'), 2)

    def test_homebrew_only_full_diff_and_mixed_core_diff(self):
        # Exercise the real CLI and both Git comparison modes.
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
            write("packaging/homebrew/verify_dmg.sh", "old\n")
            write("rust/src/lib.rs", "old\n")
            base = commit("base")
            write("packaging/homebrew/verify_dmg.sh", "new\n")
            homebrew_head = commit("homebrew only")
            write("rust/src/lib.rs", "new\n")
            mixed_head = commit("mixed core change")
            git("switch", "-qc", "upstream", base)
            write("python/tests/new\nfile.py", "upstream only")
            upstream = commit("base advanced")
            for event, head, files in (
                ("pull_request", homebrew_head, ["packaging/homebrew/verify_dmg.sh"]),
                ("pull_request", mixed_head, ["packaging/homebrew/verify_dmg.sh", "rust/src/lib.rs"]),
                ("push", homebrew_head, ["packaging/homebrew/verify_dmg.sh", "python/tests/new\nfile.py"]),
                ("workflow_dispatch", homebrew_head, [".github/ci/required.py"]),
            ):
                expected = select_jobs(files)
                for workflow in JOBS:
                    with self.subTest(head=head, workflow=workflow, event=event):
                        output = root / "output"
                        output.write_text("")
                        subprocess.run(
                            [sys.executable, str(script), workflow], cwd=root, check=True,
                            env={**os.environ, "BASE_SHA": upstream, "HEAD_SHA": head,
                                 "GITHUB_EVENT_NAME": event, "GITHUB_OUTPUT": str(output)}, capture_output=True,
                        )
                        fields = dict(line.split("=", 1) for line in output.read_text().splitlines())
                        self.assertEqual(json.loads(fields["selected"]), expected[workflow])

    def test_protected_storage_selection(self):
        for path in ("rust/tests/protected_db.rs", "python/rustle_sync/protected_db.py",
                     "resources/vectors/volume-key-v1.json", "e2e/protected_db_handoff.py"):
            self.assertIn("protected-storage-contract", select_jobs([path])["rust-ci"])
        self.assertNotIn("protected-storage-contract", select_jobs(["docs/README.md"])["rust-ci"])

    def test_gate_accepts_only_the_expected_states(self):
        states = ("success", "skipped", "failure", "cancelled", "abandoned")
        job_names = list(JOBS["rust-ci"])
        for selected in itertools.product((False, True), repeat=len(job_names)):
            jobs = [job for job, enabled in zip(job_names, selected) if enabled]
            expected = tuple("success" if enabled else "skipped" for enabled in selected)
            for results in itertools.product(states, repeat=len(job_names)):
                with self.subTest(jobs=jobs, results=results):
                    needs = {
                        "changes": {"result": "success", "outputs": {"selected": json.dumps(jobs)}},
                        **{job: {"result": result} for job, result in zip(job_names, results)},
                    }
                    if results == expected:
                        check_gate("rust-ci", needs)
                    else:
                        with self.assertRaises(SystemExit):
                            check_gate("rust-ci", needs)

    def test_failed_or_missing_selection_blocks_merge(self):
        for result, outputs in (
            ("failure", {"selected": "[]"}),
            ("cancelled", {}),
            ("success", {}),
            ("success", {"selected": "unknown"}),
            ("success", {"selected": '["unknown"]'}),
        ):
            with self.subTest(result=result, outputs=outputs), self.assertRaises(SystemExit):
                check_gate("macos-ci", {
                    "changes": {"result": result, "outputs": outputs},
                    "verify": {"result": "skipped"},
                    "dmg": {"result": "skipped"},
                    "verify-dmg": {"result": "skipped"},
                })
