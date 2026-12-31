# SPDX-License-Identifier: MPL-2.0
"""Portable notification tests plus real native Windows filesystem probes."""

import importlib.util
import os
from pathlib import Path
from queue import Empty, Queue
from struct import pack
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
import unittest

# Exercise the notification primitive without importing the still POSIX-only
# daemon/runtime. These tests also cover the source in the ordinary Linux/macOS
# suites. Native tests are defined only on Windows, so no simulated passes or
# unsupported-host skips are reported.
spec = importlib.util.spec_from_file_location(
    "windows_watch", Path(__file__).resolve().parents[1] / "rustle_sync" / "windows_watch.py",
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


def notification(*entries):
    output = bytearray()
    for i, (action, name) in enumerate(entries):
        encoded = name.encode("utf-16-le")
        length = 12 + len(encoded)
        padded = (length + 3) & ~3
        output.extend(pack("<III", padded if i < len(entries) - 1 else 0, action, len(encoded)))
        output.extend(encoded)
        output.extend(b"\0" * (padded - length))
    return bytes(output)


class WindowsNotificationTests(unittest.TestCase):
    def test_filter_internal_and_metadata(self):
        for name in (".sync\\Archive\\old", ".sync\\ID", "x\\.rustle-sync-staged\\a"):
            with self.subTest(name=name):
                self.assertFalse(watch._needs_scan(notification((1, name))))
        for name in (".sync", ".sync\\IgnoreList", ".sync\\streamslist", "nested\\例🙂.txt",
                     ".SYNC\\Archive\\possible-user-file", "nested\\.sync\\a"):
            with self.subTest(name=name):
                self.assertTrue(watch._needs_scan(notification((3, name))))
        self.assertTrue(watch._needs_scan(notification((4, ".rustle-sync-stage"), (5, "saved"))))
        self.assertTrue(watch._needs_scan(notification((4, "old"), (5, "new"))))
        self.assertFalse(watch._needs_scan(notification((1, ".sync\\Archive"),
                                                        (2, ".rustle-sync-stage"))))

    def test_incomplete_events_request_rescan(self):
        internal = notification((1, ".sync\\Archive"))
        for data in (b"", internal[:-5], notification((99, ".sync\\Archive")),
                     pack("<III", 1, 1, 4) + b"s\0y\0",
                     pack("<III", 0, 1, 2) + b"\x00\xd8",
                     internal + b"\0" * 20, notification((1, "..\\escape"))):
            with self.subTest(data=data):
                self.assertTrue(watch._needs_scan(data))

    def test_retry_and_root_replacement_with_explicit_test_double(self):
        # Scripted failures test the scheduler only, not kernel delivery.
        class Handle:
            def __init__(self, path):
                self.path = path
                self.closed = False
                self.stale = False
                self.dirty = False

            def current(self):
                return not self.stale

            def poll(self):
                dirty, self.dirty = self.dirty, False
                return dirty

            def close(self):
                self.closed = True

        made = []
        fail = Event()
        fail.set()

        def construct(path):
            if fail.is_set():
                raise OSError("unavailable test root")
            handle = Handle(path)
            made.append(handle)
            return handle

        scheduler = watch.WindowsWatcher(factory=construct)
        with scheduler.scan("a") as register:
            register("first")
            register("first/child")
        changes = Queue()
        stop = Event()
        thread = Thread(target=scheduler.run, args=(stop, changes.put))
        thread.start()
        try:
            self.assertEqual(changes.get(timeout=3), {"a"})
            fail.clear()
            self.assertEqual(changes.get(timeout=3), {"a"})
            self.assertEqual(made[0].path, "first")
            made[0].dirty = True
            self.assertEqual(changes.get(timeout=3), {"a"})
            made[0].stale = True
            self.assertEqual(changes.get(timeout=3), {"a"})
            self.assertEqual(changes.get(timeout=3), {"a"})
            self.assertTrue(made[0].closed)
            self.assertEqual(len(made), 2)
            scheduler.forget("a")
            end = monotonic() + 3
            while not made[1].closed and monotonic() < end:
                sleep(0.02)
            self.assertTrue(made[1].closed)
            with self.assertRaises(Empty):
                changes.get(timeout=0.3)
        finally:
            scheduler.close()
            stop.set()
            thread.join(3)
            self.assertFalse(thread.is_alive())


if os.name == "nt":
    class NativeWindowsWatchTests(unittest.TestCase):
        def wait_change(self, handle):
            end = monotonic() + 5
            while monotonic() < end:
                if handle.poll():
                    return
                sleep(0.02)
            self.fail("Native recursive watch did not report the change")

        def wait_quiet(self, handle):
            end = monotonic() + 4
            quiet = monotonic() + 0.3
            while monotonic() < end:
                if handle.poll() is not None:
                    quiet = monotonic() + 0.3
                elif monotonic() >= quiet:
                    return
                sleep(0.02)
            self.fail("Native watch did not settle after disposable test edit")

        def test_recursive_read_and_cancel(self):
            with TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "nested").mkdir()
                (root / ".sync").mkdir()
                handle = watch.WindowsDirectoryWatch(root)
                try:
                    self.assertTrue(handle.current())
                    self.wait_quiet(handle)
                    path = root / "nested" / "例🙂.txt"
                    path.write_bytes(b"changed")
                    self.wait_change(handle)
                    self.wait_quiet(handle)
                    path.rename(root / "nested" / "renamed")
                    self.wait_change(handle)
                    self.wait_quiet(handle)
                    (root / ".sync" / "IgnoreList").write_text("renamed", encoding="utf-8")
                    self.wait_change(handle)
                    self.wait_quiet(handle)
                    (root / "nested" / "renamed").unlink()
                    self.wait_change(handle)
                finally:
                    # No action is needed to release a pending read.
                    handle.close()
                    handle.close()
                self.assertFalse(handle.pending)
                self.assertIsNone(handle.handle)
                self.assertIsNone(handle.event)

        def test_native_registration_recovery_and_root_identity(self):
            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                root = base / "share"
                root.mkdir()
                opened = Queue()

                def native_factory(path):
                    handle = watch.WindowsDirectoryWatch(path)
                    opened.put(handle.identity)
                    return handle

                scheduler = watch.WindowsWatcher(factory=native_factory)
                changes = Queue()
                stop = Event()
                thread = Thread(target=scheduler.run, args=(stop, changes.put))
                with scheduler.scan("share") as register:
                    register(root)
                thread.start()
                try:
                    original = opened.get(timeout=5)
                    self.assertEqual(changes.get(timeout=5), {"share"})  # armed rescan
                    (root / "first").write_bytes(b"first")
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    # Ensure a watcher of an old directory identity is not
                    # mistaken for a watch of the newly named directory.
                    root.rename(base / "old")
                    root.mkdir()
                    deadline = monotonic() + 8
                    replacement = original
                    while replacement == original and monotonic() < deadline:
                        replacement = opened.get(timeout=max(0.1, deadline - monotonic()))
                    self.assertNotEqual(original, replacement)
                    # Drain root-loss/rearm hints before generating the new edit.
                    deadline = monotonic() + 5
                    while monotonic() < deadline:
                        try:
                            changes.get(timeout=0.4)
                        except Empty:
                            break
                    else:
                        self.fail("Replacement watch did not become idle")
                    (root / "new-after-reopen").write_bytes(b"new")
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    self.assertEqual((root / "new-after-reopen").read_bytes(), b"new")
                finally:
                    scheduler.close()
                    stop.set()
                    thread.join(5)
                    self.assertFalse(thread.is_alive())
