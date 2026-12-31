# SPDX-License-Identifier: MPL-2.0

"""Real cross-process Rust/Python primitive checks, including native Windows.

The Rust probe compiles product source directly because the full Windows
daemon is not yet available. This is NOT a native daemon or sync test.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


def source_module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "python" / "rustle_sync" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


storage_lock = source_module("storage_lock")
identity = source_module("windows_identity")


def child(mode, path):
    if mode == "observe":
        with open(path, "rb") as file:
            values = identity.observe_file(file)
        try:
            stamp = identity.v1_stamp(*values)
        except ValueError:
            stamp = None
        print(json.dumps([values[0], values[1].hex(), *values[2:], stamp]))
        return 0
    try:
        with storage_lock.lock_storage(path):
            print("locked", flush=True)
            if mode == "hold":
                if not sys.stdin.read(1):
                    return 2
    except RuntimeError as error:
        if "already in use" in str(error):
            print("occupied", file=sys.stderr)
            return 3
        raise
    except OSError:
        return 4
    return 0


class StoragePrimitives(unittest.TestCase):
    rust_probe = None

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rustle storage 测试 ")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def command(self, language, mode, *args):
        prefix = ([str(self.rust_probe)] if language == "rust"
                  else [sys.executable, __file__, "--child"])
        return [*prefix, mode, *map(str, args)]

    def hold(self, language):
        process = subprocess.Popen(self.command(language, "hold", self.root), stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.cleanup, process)
        received = queue.Queue()
        threading.Thread(target=lambda: received.put(process.stdout.readline().strip()), daemon=True).start()
        self.assertEqual(received.get(timeout=15), "locked")
        self.assertIsNone(process.poll())
        return process

    @staticmethod
    def cleanup(process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=15)

    def once(self, language, want):
        result = subprocess.run(self.command(language, "once", self.root),
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, want, result.stderr)
        if want == 3:
            self.assertIn("occupied", result.stderr)
        if want == 0:
            self.assertEqual(result.stdout.strip(), "locked")

    def test_cross_language_same_and_mixed_contention_and_clean_handoff(self):
        marker = self.root / "daemon.lock"
        marker.write_bytes(b"keep lock file intact")
        for owner, takeover in (("python", "rust"), ("rust", "python")):
            with self.subTest(owner=owner):
                process = self.hold(owner)
                self.once(owner, 3)
                self.once(takeover, 3)
                if os.name == "nt":
                    with self.assertRaises(OSError):
                        marker.rename(self.root / "different.lock")
                    with self.assertRaises(OSError):
                        marker.unlink()
                process.stdin.write("x")
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=15), 0)
                self.once(takeover, 0)
                self.assertEqual(marker.read_bytes(), b"keep lock file intact")

    def test_forced_exit_releases_both_implementations(self):
        for owner, takeover in (("python", "rust"), ("rust", "python")):
            with self.subTest(owner=owner):
                process = self.hold(owner)
                self.once(takeover, 3)
                process.kill()
                process.wait(timeout=15)
                # Windows can release process-held locks asynchronously.
                deadline = time.monotonic() + 5
                while True:
                    result = subprocess.run(self.command(takeover, "once", self.root),
                                            capture_output=True, text=True, timeout=15)
                    if result.returncode != 3 or time.monotonic() >= deadline:
                        break
                    time.sleep(0.05)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuse_directory_and_link(self):
        marker = self.root / "daemon.lock"
        marker.mkdir()
        for language in ("python", "rust"):
            self.once(language, 4)
        marker.rmdir()
        outside = self.root / "other"
        outside.mkdir()
        if os.name == "nt":
            # Directory junctions do not need the symlink privilege.
            subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(marker), str(outside)],
                           check=True, capture_output=True, text=True, timeout=15)
        else:
            marker.symlink_to(outside, target_is_directory=True)
        for language in ("python", "rust"):
            self.once(language, 4)
        self.assertEqual(list(outside.iterdir()), [])
        if os.name == "nt":
            marker.rmdir()
        else:
            marker.unlink()

    def test_shared_projection_vectors(self):
        epoch = 116444736000000000
        rows = [
            (1, 42, 9, epoch + 10, epoch - 1),          # signed Unix ns, not creation time
            ((1 << 63) - 1, (1 << 63) - 1, 0, epoch, epoch),
            (1, (1 << 64) + 42, 9, epoch, epoch),       # same low bytes, must not alias
            (1 << 63, 42, 0, epoch, epoch),            # wide volume serial
            (0, 42, 1, epoch, epoch),
            (1, 0, 1, epoch, epoch),                    # unavailable identity
            (1, 42, -1, epoch, epoch),
            (1, 42, 7, 0, epoch),                       # time outside signed ns range
            (1, 42, 7, epoch, (1 << 63) - 1),
        ]
        wire = "".join("%d %s %d %d %d\n" % (volume, inode.to_bytes(16, "little").hex(),
                                              size, modified, changed)
                       for volume, inode, size, modified, changed in rows)
        rust = subprocess.run(self.command("rust", "project"), input=wire, check=True,
                              capture_output=True, text=True, timeout=15).stdout.splitlines()
        py = []
        for volume, inode, size, modified, changed in rows:
            try:
                py.append(list(identity.v1_stamp(volume, inode.to_bytes(16, "little"),
                                                 size, modified, changed)))
            except ValueError:
                py.append(None)
        observed = [None if raw == "unknown" else json.loads(raw) for raw in rust]
        self.assertEqual(observed, [[1, 42, 9, 1000, -100],
                                   [(1 << 63) - 1, (1 << 63) - 1, 0, 0, 0],
                                   *([None] * 7)])
        self.assertEqual(py, observed)

    def test_native_windows_file_id_and_change_time(self):
        if os.name != "nt":
            # The standalone runner makes scope explicit when run on Unix.
            self.skipTest("native Windows observations require Windows")
        path = self.root / "ordinary.txt"
        path.write_bytes(b"original")

        def observe():
            observations = [json.loads(subprocess.run(self.command(language, "observe", path),
                                                       check=True, capture_output=True, text=True,
                                                       timeout=15).stdout)
                            for language in ("rust", "python")]
            self.assertEqual(observations[0], observations[1])
            self.assertNotEqual(observations[0][0], 0)
            self.assertNotEqual(observations[0][1], "00" * 16)
            return observations[0]

        before = observe()
        self.assertEqual(before[2], 8)
        # Explicit last-write change: both engines must use the real native
        # change time, not the Python st_ctime/creation-time alias on Windows.
        delay = 0.12
        time.sleep(delay)
        with path.open("ab") as file:
            file.write(b" update")
        after = observe()
        self.assertEqual(after[:2], before[:2])
        self.assertEqual(after[2], 15)
        self.assertNotEqual(after[3], before[3])
        self.assertNotEqual(after[4], before[4])
        replacement = self.root / "replacement"
        replacement.write_bytes(b"replacement")
        os.replace(replacement, path)
        replaced = observe()
        self.assertEqual(replaced[0], after[0])
        self.assertNotEqual(replaced[1], after[1])
        self.assertEqual(replaced[2], 11)
        for observation in (before, after, replaced):
            # Wide native identifiers remain in the observation, never
            # silently truncated into a v1 stamp.
            try:
                expected = list(identity.v1_stamp(observation[0], bytes.fromhex(observation[1]),
                                                   *observation[2:5]))
            except ValueError:
                expected = None
            self.assertEqual(observation[5], expected)


if __name__ == "__main__":
    if "--child" in sys.argv:
        sys.exit(child(sys.argv[2], Path(sys.argv[3])))
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-probe", type=Path, required=True)
    args = parser.parse_args()
    StoragePrimitives.rust_probe = args.rust_probe.resolve()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(
        StoragePrimitives))
    sys.exit(not result.wasSuccessful() or (os.name == "nt" and bool(result.skipped)))
