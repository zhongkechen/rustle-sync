# SPDX-License-Identifier: MPL-2.0

"""Real cross-process Rust/Python primitive checks, including native Windows.

The Rust probe compiles product source directly because the full Windows
daemon is not yet available. This is NOT a native daemon or sync test.
"""

import argparse
import importlib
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
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]


def source_module(name):
    # Load actual platform source files with their real relative imports,
    # without enabling the incomplete Windows rustle_sync package runtime.
    package_name = "_rustle_platform_probe"
    if package_name not in sys.modules:
        package = ModuleType(package_name)
        package.__path__ = [str(ROOT / "python" / "rustle_sync")]
        sys.modules[package_name] = package
    return importlib.import_module(package_name + "." + name)


storage_lock = source_module("storage_lock")
identity = source_module("windows_identity")


def child(mode, path, *args):
    if mode.startswith("browse"):
        browse = source_module("windows_browse")
        try:
            if mode == "browse-drives":
                print("\n".join(browse.local_drive_roots()))
            else:
                canonical, available, read, write, exec, rows = browse.browse(path, args[0], args[1:])
                print(f"{canonical}\t{available}\t{int(read)}\t{int(write)}\t{int(exec)}")
                for kind, name, full in rows:
                    print(f"{kind}\t{name}\t{full}")
            return 0
        except (OSError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 4
    if mode in ("root-observe", "root-verify", "root-hold"):
        try:
            with identity.open_root(path, *args) as token:
                print(token, flush=True)
                if mode == "root-hold" and not sys.stdin.read(1):
                    return 2
            return 0
        except (OSError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 4
    if mode == "observe":
        with open(path, "rb") as file:
            values = identity.observe_file(file)
        try:
            stamp = identity.v1_stamp(*values)
        except ValueError:
            stamp = None
        print(json.dumps([values[0], values[1].hex(), *values[2:], stamp]))
        return 0
    if mode in ("read", "read-hold"):
        source_module_io = source_module("windows_file_io")
        try:
            with source_module_io.WindowsFileSource(path) as source:
                if mode == "read-hold":
                    print("opened", flush=True)
                    if not sys.stdin.read(1):
                        return 2
                else:
                    pairs = zip(args[::2], args[1::2])
                    print(json.dumps([list(source.read_exact_at(int(offset), int(length)))
                                      for offset, length in pairs]))
            return 0
        except BlockingIOError:
            return 3
        except identity.ProviderSourceUnavailable as error:
            print(str(error), file=sys.stderr)
            return 5
        except (OSError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 4
    if mode.startswith("install"):
        install = source_module("windows_install")
        try:
            with install.WindowsInstallParent(path) as parent:
                expected = parent.identity
                if mode == "install-wrong":
                    expected = (expected[0], bytes([expected[1][0] ^ 1]) + expected[1][1:])
                if mode == "install-hold":
                    print("pinned", flush=True)
                    if not sys.stdin.read(1):
                        return 2
                parent.install_verified(expected, args[0], args[1], b"Z" * 1_048_577)
            return 0
        except BlockingIOError:
            return 3
        except (OSError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 4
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

    def test_synthetic_cloud_metadata_policy(self):
        # Metadata values only, not actual Cloud Files/OneDrive lifecycle tests.
        # Exercise lone bits, ordinary files/directories, cloud tag families,
        # unknown/mismatched tags, and hydrated cloud entries (still refused).
        rows = [
            (0x80, 0, "ordinary"),
            (0x10, 0, "ordinary"),
            (0x20 | 0x200, 0, "ordinary"),  # ordinary sparse/archive
            *[(bit, 0, "provider-unavailable")
              for bit in (0x1000, 0x40000, 0x80000, 0x100000, 0x400000)],
            (0x10 | 0x400000, 0, "provider-unavailable"),
            *[(0x400, 0x9000001A | (n << 12), "provider-unavailable")
              for n in range(16)],
            (0x10 | 0x400, 0x9000001A, "provider-unavailable"),
            (0x80, 0x9000001A, "provider-unavailable"),
            (0x400, 0xA0000003, "unsupported-reparse"),  # junction
            (0x400, 0xA000000C, "unsupported-reparse"),  # symlink
            (0x400, 0, "unsupported-reparse"),
            (0x80, 0x8000001A, "unsupported-reparse"),
            (0x400 | 0x1000, 0xA0000003, "provider-unavailable"),
        ]
        wire = "".join(f"{attributes} {tag}\n" for attributes, tag, _ in rows)
        rust = subprocess.run(self.command("rust", "source-policy"), input=wire,
                              check=True, capture_output=True, text=True, timeout=15)
        self.assertEqual(rust.stdout.splitlines(), [expected for _, _, expected in rows])
        for attributes, tag, expected in rows:
            with self.subTest(attributes=attributes, tag=tag):
                self.assertEqual(identity.source_policy(attributes, tag), expected)
                if expected == "provider-unavailable":
                    with self.assertRaisesRegex(identity.ProviderSourceUnavailable,
                                                "retain existing data and index"):
                        identity._enforce_policy(attributes, tag)
                elif expected == "unsupported-reparse":
                    with self.assertRaises(OSError) as error:
                        identity._enforce_policy(attributes, tag)
                    self.assertNotIsInstance(error.exception, identity.ProviderSourceUnavailable)
                else:
                    identity._enforce_policy(attributes, tag)

    def test_native_windows_source_policy_ordinary_and_junction(self):
        if os.name != "nt":
            self.skipTest("native Windows metadata requires Windows")
        # These files are known local test data, not simulated OneDrive data.
        # Source policy uses metadata, not the filename suffix.
        source = self.root / "payload.rsls"
        payload = b"ordinary local test content"
        source.write_bytes(payload)
        outside = self.root / "outside"
        outside.mkdir()
        outside_data = outside / "sentinel"
        outside_data.write_bytes(b"outside unchanged")
        junction = self.root / "foreign"
        subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                       check=True, capture_output=True, text=True, timeout=15)
        try:
            for language in ("python", "rust"):
                with self.subTest(language=language):
                    got = subprocess.run(self.command(language, "read", source, 0, len(payload)),
                                         capture_output=True, text=True, timeout=15)
                    self.assertEqual(got.returncode, 0, got.stderr)
                    self.assertEqual(json.loads(got.stdout), [list(payload)])
                    for entry in (outside, junction):
                        refused = subprocess.run(self.command(language, "read", entry, 0, 1),
                                                 capture_output=True, text=True, timeout=15)
                        self.assertEqual(refused.returncode, 4, refused.stderr)
                        self.assertIn("reparse point" if entry == junction else "regular",
                                      refused.stderr.lower())
                    self.assertEqual(source.read_bytes(), payload)
                    self.assertEqual(outside_data.read_bytes(), b"outside unchanged")
        finally:
            junction.rmdir()

    def test_native_windows_bounded_positioned_reads(self):
        if os.name != "nt":
            self.skipTest("native Windows source requires Windows")
        source = self.root / "source.bin"
        original = (bytes(range(251)) * 8500)[:2 * 1024 * 1024 + 4096]
        source.write_bytes(original)
        ranges = [4096, 31, 0, 64, len(original) - 12, 12, 2000, 1024]
        for language in ("python", "rust"):
            with self.subTest(language=language):
                got = subprocess.run(self.command(language, "read", source, *ranges),
                                     text=True, capture_output=True, timeout=15)
                self.assertEqual(got.returncode, 0, got.stderr)
                wanted = [list(original[offset:offset + length])
                          for offset, length in zip(ranges[::2], ranges[1::2])]
                self.assertEqual(json.loads(got.stdout), wanted)
                for offset, length in ((len(original) - 2, 3), (0, 0), (0, 2 * 1024 * 1024 + 1)):
                    bad = subprocess.run(self.command(language, "read", source, offset, length),
                                         capture_output=True, text=True, timeout=15)
                    self.assertEqual(bad.returncode, 4, bad.stderr)
        self.assertEqual(source.read_bytes(), original)

    def test_native_windows_source_sharing_busy_then_safe_retry(self):
        if os.name != "nt":
            self.skipTest("native Windows source requires Windows")
        import ctypes
        from ctypes import wintypes

        path = self.root / "source.bin"
        temporary = self.root / "candidate.bin"
        original = b"previous bytes"
        path.write_bytes(original)
        temporary.write_bytes(b"verified candidate placeholder")

        # Existing editor with write access and no sharing. Reading must be
        # an explicit busy outcome, not a missing/empty version or deletion.
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        editor = kernel.CreateFileW(str(path), 0x40000000, 0, None, 3, 0, None)
        self.assertNotEqual(editor, ctypes.c_void_p(-1).value)
        try:
            for language in ("python", "rust"):
                blocked = subprocess.run(self.command(language, "read", path, 0, len(original)),
                                         capture_output=True, text=True, timeout=15)
                self.assertEqual(blocked.returncode, 3, blocked.stderr)
        finally:
            self.assertTrue(kernel.CloseHandle(editor))

        # Each source must acquire successfully on a separate explicit retry.
        for language in ("python", "rust"):
            with self.subTest(language=language):
                got = subprocess.run(self.command(language, "read", path, 0, len(original)),
                                     capture_output=True, text=True, check=True, timeout=15)
                self.assertEqual(json.loads(got.stdout), [list(original)])
                process = subprocess.Popen(self.command(language, "read-hold", path),
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True)
                self.addCleanup(self.cleanup, process)
                received = queue.Queue()
                threading.Thread(target=lambda: received.put(process.stdout.readline().strip()),
                                 daemon=True).start()
                self.assertEqual(received.get(timeout=15), "opened")
                # Deny both a writer and name replacement during the held read.
                with self.assertRaises(OSError):
                    path.open("r+b")
                with self.assertRaises(OSError):
                    os.replace(temporary, path)
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(temporary.read_bytes(), b"verified candidate placeholder")
                process.stdin.write("x")
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=15), 0)
        # No actual installation helper is claimed here. The external fixture
        # can replace safely after both sources release their handles.
        os.replace(temporary, path)
        self.assertEqual(path.read_bytes(), b"verified candidate placeholder")

    def test_native_windows_install_verified_no_clobber(self):
        if os.name != "nt":
            self.skipTest("native Windows installation requires Windows")
        for language in ("python", "rust"):
            with self.subTest(language=language):
                parent = self.root / language
                parent.mkdir()
                stage = parent / "rustle-stage-test"
                target = parent / "new.bin"

                def install(mode="install", destination=target.name, want=0):
                    result = subprocess.run(self.command(language, mode, parent, stage.name, destination),
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, want, result.stderr)

                install("install-wrong", want=4)
                self.assertEqual(list(parent.iterdir()), [])
                stage.write_bytes(b"existing staging file")
                install(want=4)
                self.assertEqual(stage.read_bytes(), b"existing staging file")
                stage.unlink()
                install(destination="bad:stream", want=4)
                self.assertEqual(list(parent.iterdir()), [])

                # A separate process holds the actual destination directory.
                # Create a concurrent local file after pinning, before commit.
                process = subprocess.Popen(self.command(language, "install-hold", parent,
                                                         stage.name, target.name),
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True)
                self.addCleanup(self.cleanup, process)
                received = queue.Queue()
                threading.Thread(target=lambda: received.put(process.stdout.readline().strip()),
                                 daemon=True).start()
                self.assertEqual(received.get(timeout=15), "pinned")
                with self.assertRaises(OSError):
                    parent.rename(self.root / (language + "-moved"))
                target.write_bytes(b"local concurrent edit")
                process.stdin.write("x")
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=15), 4, process.stderr.read())
                self.assertEqual(target.read_bytes(), b"local concurrent edit")
                self.assertFalse(stage.exists())

                # An occupied directory has an explicit pending result. Retry
                # only after the native conflicting handle is released.
                import ctypes
                from ctypes import wintypes
                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                               wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
                kernel.CreateFileW.restype = wintypes.HANDLE
                kernel.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel.CloseHandle.restype = wintypes.BOOL
                held = kernel.CreateFileW(str(parent), 0x40000000, 0, None, 3, 0x02000000, None)
                self.assertNotEqual(held, ctypes.c_void_p(-1).value)
                try:
                    install(want=3)
                finally:
                    self.assertTrue(kernel.CloseHandle(held))
                self.assertEqual(target.read_bytes(), b"local concurrent edit")
                target.unlink()
                install()
                self.assertEqual(target.read_bytes(), b"Z" * 1_048_577)
                self.assertFalse(stage.exists())
                self.assertEqual(list(parent.iterdir()), [target])

    def test_lossless_root_token_vectors(self):
        guid = "12345678-ABCD-1234-abcd-0123456789ef"
        rows = [
            (guid, 2**64 - 1, (2**127 + 42).to_bytes(16, "little")),
            (guid.lower(), 2**64 - 1, (2**127 + 42).to_bytes(16, "little")),
            (guid, 2**64 - 1, (42).to_bytes(16, "little")),
            (guid, 0, bytes.fromhex("01" * 16)),
            (guid, 1, bytes(16)),
            ("00000000-0000-0000-0000-000000000000", 1, bytes.fromhex("01" * 16)),
            ("12345678-xbcd-1234-abcd-0123456789ef", 1, bytes.fromhex("01" * 16)),
            ("12345678abcd1234abcd0123456789ef", 1, bytes.fromhex("01" * 16)),
        ]
        wire = "".join(f"{g} {v} {i.hex()}\n" for g, v, i in rows)
        rust = subprocess.run(self.command("rust", "root-token"), input=wire, check=True,
                              capture_output=True, text=True, timeout=15).stdout.splitlines()
        py = []
        for row in rows:
            try:
                py.append(identity.root_token(*row))
            except ValueError:
                py.append("unknown")
        self.assertEqual(rust, py)
        self.assertEqual(py[0], guid.lower() + ":ffffffffffffffff:2a" + "00" * 14 + "80")
        self.assertEqual(py[0], py[1])
        self.assertNotEqual(py[0], py[2])
        self.assertEqual(py[3:], ["unknown"] * 5)

    def test_native_windows_read_only_directory_browse(self):
        if os.name != "nt":
            self.skipTest("native Windows browse requires Windows")
        import csv
        # Checkout-drive fixture avoids runner-provided short TEMP aliases.
        with tempfile.TemporaryDirectory(prefix="browse fixture 测试 ", dir=ROOT) as temporary:
            base = Path(temporary).resolve(strict=True)
            allowed = base / "Allowed 目录"
            outside = base / "Outside"
            protected = allowed / "Private"
            listed = allowed / "Browse 测试"
            for directory in (allowed, outside, protected, listed):
                directory.mkdir()
            (listed / "Child 空格").mkdir()
            (listed / "file 文件.txt").write_bytes(b"untouched")
            (outside / "private.txt").write_bytes(b"not listed")
            junction = listed / "foreign"
            subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                           check=True, capture_output=True, text=True, timeout=15)

            def invoke(language, mode, *args, want=0):
                result = subprocess.run(self.command(language, mode, *args), capture_output=True,
                                        encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                                        timeout=15)
                self.assertEqual(result.returncode, want, result.stderr)
                return result.stdout.splitlines()

            try:
                drives = [invoke(language, "browse-drives", base) for language in ("python", "rust")]
                self.assertEqual(*drives)
                self.assertIn(base.anchor.upper(), drives[0])
                if len(drives[0]) > 1:
                    print("Additional fixed drive enumerated; separate directory not provisioned", flush=True)
                else:
                    print("Only one fixed drive on this runner; second-drive contents not exercised", flush=True)
                results = []
                for language in ("python", "rust"):
                    rows = invoke(language, "browse", listed, allowed, protected)
                    header = rows[0].split("\t")
                    self.assertEqual(header[0], str(listed))
                    self.assertGreater(int(header[1]), 0)
                    self.assertEqual(header[2:], ["1", "1", "1"])
                    self.assertEqual(rows[1:], [
                        f"dir\tChild 空格\t{listed / 'Child 空格'}",
                        f"file\tfile 文件.txt\t{listed / 'file 文件.txt'}",
                    ])
                    results.append(rows[1:])
                    for denied, root, excluded in ((outside, allowed, ()), (junction, allowed, ()),
                                                  (protected, allowed, (protected,)),
                                                  (allowed, allowed, (protected,)),
                                                  (r"\\unavailable.invalid\share", allowed, ()),
                                                  (str(base.drive) + "relative", allowed, ()),
                                                  (str(listed) + ":stream", allowed, ())):
                        invoke(language, "browse", denied, root, *excluded, want=4)
                self.assertEqual(*results)
                import ctypes
                from ctypes import wintypes
                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.GetShortPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
                kernel.GetShortPathNameW.restype = wintypes.DWORD
                short = ctypes.create_unicode_buffer(32768)
                count = kernel.GetShortPathNameW(str(listed), short, len(short))
                if count and count < len(short) and short.value.lower() != str(listed).lower():
                    for language in ("python", "rust"):
                        invoke(language, "browse", short.value, allowed, want=4)
                else:
                    print("8.3 alias unavailable on this NTFS fixture; no alias pass claimed", flush=True)
                sid = next(csv.reader([subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"],
                                                               text=True).strip()]))[1]
                # Deny adding files/subdirectories, not reading. Modify only
                # this disposable fixture ACL, then restore for cleanup.
                subprocess.run(["icacls", str(listed), "/deny", f"*{sid}:(WD,AD)"],
                               check=True, capture_output=True, timeout=15)
                try:
                    for language in ("python", "rust"):
                        header = invoke(language, "browse", listed, allowed)[0].split("\t")
                        self.assertEqual(header[2:], ["1", "0", "1"])
                finally:
                    subprocess.run(["icacls", str(listed), "/remove:d", f"*{sid}"],
                                   check=True, capture_output=True, timeout=15)
                self.assertEqual((listed / "file 文件.txt").read_bytes(), b"untouched")
                self.assertEqual((outside / "private.txt").read_bytes(), b"not listed")
            finally:
                junction.rmdir()

    def test_native_windows_root_restart_rename_and_replacement(self):
        if os.name != "nt":
            self.skipTest("native Windows root observations require Windows")
        original = self.root / "shared"
        original.mkdir()
        (original / "sentinel").write_bytes(b"keep this")
        moved = self.root / "moved"
        record = self.root / "registered.json"

        def run(language, mode, path, *args, expected=0):
            result = subprocess.run(self.command(language, mode, path, *args),
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, expected, result.stderr)
            return result.stdout.strip()

        token = run("python", "root-observe", original)
        self.assertRegex(token, r"^[0-9a-f-]{36}:[0-9a-f]{16}:[0-9a-f]{32}$")
        record.write_text(json.dumps(token), encoding="utf-8")
        for language in ("rust", "python"):
            saved = json.loads(record.read_text(encoding="utf-8"))
            self.assertEqual(run(language, "root-verify", original, saved), token)
            p = subprocess.Popen(self.command(language, "root-hold", original, saved),
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
            self.addCleanup(self.cleanup, p)
            received = queue.Queue()
            threading.Thread(target=lambda: received.put(p.stdout.readline().strip()),
                             daemon=True).start()
            self.assertEqual(received.get(timeout=15), token)
            with self.assertRaises(OSError):
                original.rename(moved)
            p.stdin.write("x")
            p.stdin.flush()
            self.assertEqual(p.wait(timeout=15), 0)
        original.rename(moved)
        original.mkdir()
        junction = self.root / "junction"
        subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(moved)],
                       check=True, capture_output=True, text=True, timeout=15)
        try:
            for language in ("rust", "python"):
                self.assertEqual(run(language, "root-verify", moved, token), token)
                self.assertNotEqual(run(language, "root-observe", original), token)
                for invalid in (original, junction, self.root / "missing", moved / "sentinel"):
                    run(language, "root-verify", invalid, token, expected=4)
                run(language, "root-verify", moved, "", expected=4)
            self.assertEqual((moved / "sentinel").read_bytes(), b"keep this")
            self.assertEqual(list(original.iterdir()), [])
            self.assertEqual(json.loads(record.read_text(encoding="utf-8")), token)
        finally:
            junction.rmdir()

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
        sys.exit(child(sys.argv[2], Path(sys.argv[3]), *sys.argv[4:]))
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-probe", type=Path, required=True)
    args = parser.parse_args()
    StoragePrimitives.rust_probe = args.rust_probe.resolve()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(
        StoragePrimitives))
    sys.exit(not result.wasSuccessful() or (os.name == "nt" and bool(result.skipped)))
