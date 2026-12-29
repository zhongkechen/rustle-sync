"""Exercise the self-hosted Rust bootstrap with isolated CLI fixtures."""

import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().with_name("prepare_macos_rust.sh")
WORKFLOW = SCRIPT.parents[1] / "workflows" / "macos-ci.yml"

RUSTUP = """#!/bin/bash
set -eu
printf '%s\\n' "$*" >> "$CALLS"
case "$*" in
  'which --toolchain stable cargo') echo "$STABLE_BIN/cargo" ;;
  'which --toolchain stable rustfmt') echo "$STABLE_BIN/rustfmt" ;;
  'toolchain install stable --profile minimal --component rustfmt')
    /bin/cp "$FIXTURE_BINARY" "$STABLE_BIN/cargo"
    /bin/cp "$FIXTURE_BINARY" "$STABLE_BIN/rustfmt" ;;
  'run stable cargo --version') test -x "$STABLE_BIN/cargo" ;;
  'run stable cargo fmt --version') test -x "$STABLE_BIN/rustfmt" ;;
  'run stable rustc -vV') echo "host: $RUST_HOST" ;;
  *) exit 99 ;;
esac
"""

BREW = """#!/bin/bash
set -eu
printf '%s\\n' "$*" >> "$BREW_CALLS"
case "$*" in
  '--prefix rustup') echo "$KEG" ;;
  'install rustup') /bin/cp "$FIXTURE_RUSTUP" "$KEG/bin/rustup" ;;
  *) exit 99 ;;
esac
"""


class MacOSRustTests(unittest.TestCase):
    def exercise(self, *, installed_rustup=False, installed_keg=False,
                 installed_stable=False, host="aarch64-apple-darwin", missing_brew=False):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            keg = root / "keg"
            stable = root / "stable"
            cargo_home = root / "cargo-home"
            for directory in (bin_dir, keg / "bin", stable, cargo_home / "bin"):
                directory.mkdir(parents=True)

            def executable(path, body):
                path.write_text(body)
                path.chmod(0o755)

            binary = root / "fixture-binary"
            executable(binary, "#!/bin/bash\nexit 0\n")
            rustup_fixture = root / "fixture-rustup"
            executable(rustup_fixture, RUSTUP)
            if installed_rustup:
                shutil.copy2(rustup_fixture, cargo_home / "bin" / "rustup")
            if installed_keg:
                shutil.copy2(rustup_fixture, keg / "bin" / "rustup")
            if installed_stable:
                for name in ("cargo", "rustfmt"):
                    shutil.copy2(binary, stable / name)
            # An unrelated Homebrew cargo must never be invoked.
            executable(bin_dir / "cargo", "#!/bin/bash\nexit 99\n")
            executable(bin_dir / "uname", "#!/bin/bash\necho Darwin\n")
            if not missing_brew:
                executable(bin_dir / "brew", BREW)
            for name in ("grep", "dirname"):
                (bin_dir / name).symlink_to(shutil.which(name))
            paths, envfile, calls, brew_calls = (root / name for name in ("path", "env", "calls", "brew-calls"))
            for file in (paths, envfile, calls, brew_calls):
                file.touch()
            env = {
                **os.environ, "HOME": str(root), "CARGO_HOME": str(cargo_home),
                "PATH": str(bin_dir), "GITHUB_PATH": str(paths), "GITHUB_ENV": str(envfile),
                "KEG": str(keg), "STABLE_BIN": str(stable), "CALLS": str(calls),
                "BREW_CALLS": str(brew_calls), "FIXTURE_BINARY": str(binary),
                "FIXTURE_RUSTUP": str(rustup_fixture), "RUST_HOST": host,
            }
            result = subprocess.run(["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True)
            return result, paths.read_text().splitlines(), envfile.read_text(), calls.read_text(), brew_calls.read_text(), str(stable)

    def test_standalone_cargo_without_rustup_installs_keg_and_stable(self):
        result, paths, env, calls, brew, stable = self.exercise()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("install rustup", brew)
        self.assertIn("toolchain install stable --profile minimal --component rustfmt", calls)
        self.assertIn("run stable cargo fmt --version", calls)
        self.assertEqual(paths[-1], stable)
        self.assertEqual(env, "RUSTUP_TOOLCHAIN=stable\n")

    def test_existing_keg_is_reused_without_reinstalling(self):
        result, _, _, calls, brew, _ = self.exercise(installed_keg=True, installed_stable=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("install rustup", brew)
        self.assertNotIn("toolchain install", calls)

    def test_existing_rustup_is_reused_without_homebrew(self):
        result, _, _, calls, brew, _ = self.exercise(installed_rustup=True, installed_stable=True, missing_brew=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(brew, "")
        self.assertNotIn("toolchain install", calls)

    def test_non_native_toolchain_is_rejected(self):
        result, _, env, _, _, _ = self.exercise(host="x86_64-apple-darwin")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Native aarch64-apple-darwin", result.stderr)
        self.assertEqual(env, "")

    def test_no_rustup_or_homebrew_gives_actionable_error(self):
        result, _, _, _, _, _ = self.exercise(missing_brew=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Install rustup or Homebrew", result.stderr)

    def test_workflow_bootstraps_before_cache_and_invokes_rustup_explicitly(self):
        workflow = WORKFLOW.read_text()
        verify, dmg = workflow.split("\n  verify:\n", 1)[1].split("\n  dmg:\n", 1)
        dmg = dmg.split("\n  publish:\n", 1)[0]
        for job in (verify, dmg):
            step = job.split("      - name: Prepare Rust stable toolchain", 1)[1].split("      - name:", 1)[0]
            self.assertIn("if: runner.environment == 'self-hosted'", step)
            self.assertIn("bash .github/ci/prepare_macos_rust.sh", step)
            self.assertLess(job.index("prepare_macos_rust.sh"), job.index("Swatinem/rust-cache"))
        for command in ("fmt --check", "test --locked", "build --locked"):
            self.assertIn("rustup run stable cargo " + command, verify)
        self.assertNotIn("cargo +stable", verify)

    def test_rust_cache_runs_only_on_github_hosted_macos(self):
        workflow = WORKFLOW.read_text()
        verify, dmg = workflow.split("\n  verify:\n", 1)[1].split("\n  dmg:\n", 1)
        dmg = dmg.split("\n  publish:\n", 1)[0]
        for job in (verify, dmg):
            cache = job.split("      - uses: Swatinem/rust-cache@", 1)[1].split("      - ", 1)[0]
            self.assertIn("if: runner.environment == 'github-hosted'", cache)
            self.assertIn("workspaces: rust", cache)
