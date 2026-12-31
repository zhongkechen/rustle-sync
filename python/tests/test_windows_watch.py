# SPDX-License-Identifier: MPL-2.0
"""Portable notification tests plus real native Windows filesystem probes."""

import os
from pathlib import Path
from queue import Empty, Queue
from struct import pack
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from rustle_sync import watch as selection
from rustle_sync import windows_watch as watch

# The production selector and native watcher can be imported independently
# of the still platform-gated daemon. Native tests use actual Win32 handles.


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

    def test_disabled_or_unavailable_watcher_does_not_start(self):
        with patch.object(selection, "DirectoryWatcher", side_effect=OSError("test unavailable")) as new:
            self.assertIsNone(selection.create_directory_watcher(False))
            new.assert_not_called()
            self.assertIsNone(selection.create_directory_watcher(True))
            new.assert_called_once_with()

    def test_invalidated_scan_callback_cannot_register_stale_root(self):
        scheduler = watch.WindowsWatcher()
        with scheduler.scan("share") as old_scan:
            scheduler.forget("share")
            old_scan("obsolete")
            with scheduler.scan("share") as new_scan:
                new_scan("new")
            self.assertEqual(scheduler._roots["share"][0], "new")
        first = scheduler._roots["share"]
        with scheduler.scan("share") as scan:
            scan("new")
        self.assertEqual(first, scheduler._roots["share"])
        scheduler.forget("share")
        with scheduler.scan("share") as scan:
            scan("new")
        self.assertNotEqual(first, scheduler._roots["share"])
        scheduler.close()
        with scheduler.scan("share") as scan:
            scan("after-close")
        self.assertFalse(scheduler._roots)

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

        def test_native_daemon_selector_recovers_initial_gap_pause_and_reconfigure(self):
            self.assertIs(selection.DirectoryWatcher, watch.WindowsWatcher)
            self.assertIsNone(selection.create_directory_watcher(False))
            with TemporaryDirectory() as tmp:
                root = Path(tmp) / "root"
                other = Path(tmp) / "other"
                root.mkdir()
                other.mkdir()
                scheduler = selection.create_directory_watcher(True)
                self.assertIsInstance(scheduler, watch.WindowsWatcher)
                stop, changes = Event(), Queue()
                thread = Thread(target=scheduler.run, args=(stop, changes.put))
                # Use the scan callback just as Folder.scan does. The edit is
                # made after registration but before the native thread arms.
                with scheduler.scan("share") as scan:
                    scan(root)
                (root / "registration-gap").write_bytes(b"initial")
                thread.start()
                try:
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    self.assertEqual((root / "registration-gap").read_bytes(), b"initial")
                    scheduler.forget("share")
                    (root / "while-paused").write_bytes(b"paused")
                    # The same path registered again still needs a fresh
                    # baseline even if the notification thread didn't see the
                    # intermediate forget.
                    with scheduler.scan("share") as scan:
                        scan(root)
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    self.assertEqual((root / "while-paused").read_bytes(), b"paused")
                    scheduler.forget("share")
                    with scheduler.scan("share") as stale:
                        scheduler.forget("share")
                        stale(root)
                        with scheduler.scan("share") as scan:
                            scan(other)
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    # Wait for reconfiguration hints to settle; changes to the
                    # previous root must no longer be delivered.
                    deadline = monotonic() + 5
                    while monotonic() < deadline:
                        try:
                            changes.get(timeout=0.4)
                        except Empty:
                            break
                    else:
                        self.fail("Reconfigured watch did not settle")
                    (root / "stale").write_bytes(b"old")
                    with self.assertRaises(Empty):
                        changes.get(timeout=0.4)
                    (other / "new").write_bytes(b"new")
                    self.assertEqual(changes.get(timeout=5), {"share"})
                    self.assertEqual((other / "new").read_bytes(), b"new")
                finally:
                    scheduler.close()
                    stop.set()
                    thread.join(5)
                    self.assertFalse(thread.is_alive())

        def test_native_atomic_changes_and_independent_busy_roots(self):
            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                a, b = base / "a", base / "b"
                a.mkdir()
                b.mkdir()
                (a / ".sync").mkdir()
                scheduler = selection.create_directory_watcher(True)
                changes, stop = Queue(), Event()
                thread = Thread(target=scheduler.run, args=(stop, changes.put))

                def quiet():
                    deadline = monotonic() + 5
                    while monotonic() < deadline:
                        try:
                            changes.get(timeout=0.4)
                        except Empty:
                            return
                    self.fail("Root notifications did not settle")

                with scheduler.scan("a") as scan:
                    scan(a)
                with scheduler.scan("b") as scan:
                    scan(b)
                thread.start()
                try:
                    initial = set()
                    deadline = monotonic() + 5
                    while initial != {"a", "b"} and monotonic() < deadline:
                        initial.update(changes.get(timeout=max(0.1, deadline - monotonic())))
                    self.assertEqual(initial, {"a", "b"})
                    quiet()
                    nested = base / "nested"
                    nested.mkdir()
                    for i in range(80):
                        (nested / str(i)).write_bytes(b"busy")
                    nested.rename(a / "nested")
                    self.assertEqual(changes.get(timeout=5), {"a"})
                    quiet()
                    staging = base / "staging"
                    staging.write_bytes(b"atomic save")
                    os.replace(staging, a / "nested" / "0")
                    self.assertEqual(changes.get(timeout=5), {"a"})
                    quiet()
                    os.utime(a / "nested" / "0", (10_000, 10_000))
                    self.assertEqual(changes.get(timeout=5), {"a"})
                    quiet()
                    (a / ".sync" / "StreamsList").write_text("*", encoding="utf-8")
                    self.assertEqual(changes.get(timeout=5), {"a"})
                    quiet()
                    (b / "independent").write_bytes(b"b")
                    self.assertEqual(changes.get(timeout=5), {"b"})
                    self.assertEqual((a / "nested" / "0").read_bytes(), b"atomic save")
                    self.assertEqual(len(list((a / "nested").iterdir())), 80)
                finally:
                    scheduler.close()
                    stop.set()
                    thread.join(5)
                    self.assertFalse(thread.is_alive())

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
