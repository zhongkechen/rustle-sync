# SPDX-License-Identifier: MPL-2.0
from threading import Event, Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rustle_sync import watch


class FSEventsRecoveryTests(unittest.TestCase):
    def test_ancestor_and_drop_events_are_not_filtered_like_writes(self):
        roots = {"a": b"/vol/a", "b": b"/other/b"}
        self.assertEqual(watch._match_fsevents([(b"/vol", 0)], roots), set())
        self.assertEqual(watch._match_fsevents([(b"/vol/a/f", 0)], roots), {"a"})
        self.assertEqual(watch._match_fsevents([(b"/vol", watch.FSEVENT_FLAG_MOUNT)], roots), {"a"})
        self.assertEqual(watch._match_fsevents([(b"/", watch.FSEVENT_FLAG_KERNEL_DROPPED)], roots),
                         {"a", "b"})

    def test_unchanged_roots_retry_and_reconcile_before_ordinary_events(self):
        watcher = watch._FSEventsWatcher.__new__(watch._FSEventsWatcher)
        watcher.roots = {"a": b"/vol/a", "b": b"/other/b"}
        watcher.lock = Lock()
        watcher._rebuild = watcher._refresh_stream = watcher._closed = False
        watcher._run_loop = watcher._stream = None
        watcher._pending = set()
        watcher._active_paths = ()
        watcher._default_mode = watcher._array_callbacks = watcher._callback = None
        watcher._wakeup = Event()
        starts = iter((False, True))
        stopping = Event()
        scans = []

        def event(*args):
            if scans:
                watcher._on_events(None, None, 1, [b"/vol/a/second"], [0], None)
                stopping.set()

        noop = lambda *args: None
        watcher._cf = SimpleNamespace(
            CFStringCreateWithBytes=lambda *args: 1, CFArrayCreate=lambda *args: 1,
            CFRunLoopGetCurrent=lambda: 1, CFRetain=noop, CFRelease=noop,
            CFRunLoopRunInMode=event,
        )
        watcher._cs = SimpleNamespace(
            FSEventStreamCreate=lambda *args: 1, FSEventStreamStart=lambda *args: next(starts),
            FSEventStreamScheduleWithRunLoop=noop, FSEventStreamStop=noop,
            FSEventStreamInvalidate=noop, FSEventStreamRelease=noop,
        )
        # Advance the deterministic clock beyond the retry deadline.
        with patch.object(watch, "monotonic", side_effect=[0.0, 1.0]):
            with self.assertLogs(watch.log, level="INFO") as logs:
                watcher.run(stopping, scans.append)
        self.assertEqual(scans, [{"a", "b"}, {"a"}])
        self.assertIn("periodic scans continue", logs.output[0])
        self.assertIn("recovered", logs.output[1])
