# SPDX-License-Identifier: MPL-2.0

"""Turn native filesystem notifications into requests to rescan shared folders."""

from collections import defaultdict
from contextlib import contextmanager
import ctypes
import errno
import logging
import os
import select
from struct import Struct
import sys
from threading import Event, Lock
from time import monotonic


log = logging.getLogger(__name__)
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
WATCH_MASK = (IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
              | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
EVENT_HEADER = Struct("iIII")

CF_STRING_ENCODING_UTF8 = 0x08000100
FSEVENT_STREAM_EVENT_ID_SINCE_NOW = 0xFFFFFFFFFFFFFFFF
FSEVENT_STREAM_CREATE_FLAG_NO_DEFER = 0x00000002
FSEVENT_STREAM_CREATE_FLAG_WATCH_ROOT = 0x00000004
FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS = 0x00000010
FSEVENT_FLAG_MUST_SCAN_SUBDIRS = 0x00000001
FSEVENT_FLAG_USER_DROPPED = 0x00000002
FSEVENT_FLAG_KERNEL_DROPPED = 0x00000004
FSEVENT_FLAG_HISTORY_DONE = 0x00000010
FSEVENT_FLAG_ROOT_CHANGED = 0x00000020
FSEVENT_FLAG_MOUNT = 0x00000040
FSEVENT_FLAG_UNMOUNT = 0x00000080
_FSEVENT_RESCAN_FLAGS = (
    FSEVENT_FLAG_MUST_SCAN_SUBDIRS | FSEVENT_FLAG_USER_DROPPED | FSEVENT_FLAG_KERNEL_DROPPED
    | FSEVENT_FLAG_ROOT_CHANGED | FSEVENT_FLAG_MOUNT | FSEVENT_FLAG_UNMOUNT
)


def _trim_slash(path):
    while len(path) > 1 and path.endswith(b"/"):
        path = path[:-1]
    return path


def _match_fsevents(events, roots):
    """Map macOS FSEvents `(path_bytes, flags)` pairs to affected folder IDs."""
    changed = set()
    normalized = [(fid, _trim_slash(root)) for fid, root in roots.items()]
    for raw_path, flags in events:
        if flags & FSEVENT_FLAG_HISTORY_DONE:
            continue
        if flags & (FSEVENT_FLAG_USER_DROPPED | FSEVENT_FLAG_KERNEL_DROPPED):
            changed.update(roots)
            continue
        path = _trim_slash(raw_path)
        if not path and (flags & _FSEVENT_RESCAN_FLAGS):
            changed.update(roots)
            continue
        for fid, root in normalized:
            if fid in changed:
                continue
            if path == root:
                changed.add(fid)
                continue
            prefix = root + b"/" if root != b"/" else b"/"
            if not path.startswith(prefix):
                ancestor = path.rstrip(b"/") + b"/"
                if flags & _FSEVENT_RESCAN_FLAGS and root.startswith(ancestor):
                    changed.add(fid)
                continue
            if flags & _FSEVENT_RESCAN_FLAGS:
                changed.add(fid)
                continue
            relative = path[len(prefix):]
            if relative in (b".sync", b".sync/IgnoreList", b".sync/StreamsList"):
                changed.add(fid)
                continue
            if relative.startswith(b".sync/"):
                continue
            parts = relative.split(b"/")
            if all(not part.startswith(b".rustle-sync-") for part in parts):
                changed.add(fid)
    return changed


class _InotifyWatcher:
    def __init__(self):
        libc = ctypes.CDLL(None, use_errno=True)
        init = libc.inotify_init1
        init.argtypes = (ctypes.c_int,)
        self._add = libc.inotify_add_watch
        self._add.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
        self._remove = libc.inotify_rm_watch
        self._remove.argtypes = (ctypes.c_int, ctypes.c_int)
        self.fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        self.lock = Lock()
        self.subscribers = defaultdict(set)
        self.watches = defaultdict(set)
        self.warned = False

    @contextmanager
    def scan(self, fid):
        seen = set()

        def watch(path, *, metadata=False):
            with self.lock:
                descriptor = self._add(self.fd, os.fsencode(path), WATCH_MASK)
                if descriptor < 0:
                    code = ctypes.get_errno()
                    if code not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP) and not self.warned:
                        self.warned = True
                        log.warning("Some directories could not be watched; periodic scans remain active: %s",
                                    os.strerror(code))
                    return
                self.subscribers[descriptor].add((fid, metadata))
                self.watches[fid].add((descriptor, metadata))
                seen.add((descriptor, metadata))

        yield watch
        with self.lock:
            self._prune(fid, seen)

    def _prune(self, fid, keep):
        watches = self.watches.get(fid, set())
        for descriptor, metadata in watches - keep:
            subscribers = self.subscribers[descriptor]
            subscribers.discard((fid, metadata))
            if not subscribers:
                self.subscribers.pop(descriptor)
                self._remove(self.fd, descriptor)
        watches.intersection_update(keep)
        if not watches:
            self.watches.pop(fid, None)

    def forget(self, fid):
        with self.lock:
            self._prune(fid, set())

    def changed_folders(self, events):
        changed = set()
        offset = 0
        with self.lock:
            while offset < len(events):
                descriptor, mask, _, length = EVENT_HEADER.unpack_from(events, offset)
                offset += EVENT_HEADER.size
                name = events[offset:offset + length].partition(b"\0")[0]
                offset += length
                if mask & IN_Q_OVERFLOW:
                    changed.update(self.watches)
                subscribers = self.subscribers.get(descriptor, ())
                for fid, metadata in subscribers:
                    if (metadata and name in (b"", b"IgnoreList", b"StreamsList")
                            or not metadata and not name.startswith(b".rustle-sync-")):
                        changed.add(fid)
                    if mask & IN_IGNORED:
                        self.watches[fid].discard((descriptor, metadata))
                        if not self.watches[fid]:
                            self.watches.pop(fid)
                if mask & IN_IGNORED:
                    self.subscribers.pop(descriptor, None)
        return changed

    def run(self, stopping, rescan):
        poll = select.poll()
        poll.register(self.fd, select.POLLIN)
        while not stopping.is_set():
            try:
                if not poll.poll(500):
                    continue
                events = os.read(self.fd, 65536)
            except BlockingIOError:
                continue
            except OSError as error:
                log.warning("Filesystem notifications stopped; periodic scans remain active: %s", error)
                return
            if not events:
                return
            changed = self.changed_folders(events)
            if changed:
                rescan(changed)

    def close(self):
        os.close(self.fd)


class _FSEventsWatcher:
    """macOS FSEvents watcher scheduled on the watcher thread's CFRunLoop."""

    _CALLBACK_TYPE = ctypes.CFUNCTYPE(
        None,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint64),
    )

    def __init__(self):
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cs = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")

        cf.CFStringCreateWithBytes.argtypes = (
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ssize_t, ctypes.c_uint32, ctypes.c_uint8,
        )
        cf.CFStringCreateWithBytes.restype = ctypes.c_void_p
        cf.CFArrayCreate.argtypes = (
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_ssize_t, ctypes.c_void_p,
        )
        cf.CFArrayCreate.restype = ctypes.c_void_p
        cf.CFRetain.argtypes = (ctypes.c_void_p,)
        cf.CFRetain.restype = ctypes.c_void_p
        cf.CFRelease.argtypes = (ctypes.c_void_p,)
        cf.CFRelease.restype = None
        cf.CFRunLoopGetCurrent.argtypes = ()
        cf.CFRunLoopGetCurrent.restype = ctypes.c_void_p
        cf.CFRunLoopRunInMode.argtypes = (ctypes.c_void_p, ctypes.c_double, ctypes.c_uint8)
        cf.CFRunLoopRunInMode.restype = ctypes.c_int32
        cf.CFRunLoopStop.argtypes = (ctypes.c_void_p,)
        cf.CFRunLoopStop.restype = None

        cs.FSEventStreamCreate.argtypes = (
            ctypes.c_void_p, self._CALLBACK_TYPE, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_uint64, ctypes.c_double, ctypes.c_uint32,
        )
        cs.FSEventStreamCreate.restype = ctypes.c_void_p
        cs.FSEventStreamScheduleWithRunLoop.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        cs.FSEventStreamScheduleWithRunLoop.restype = None
        cs.FSEventStreamStart.argtypes = (ctypes.c_void_p,)
        cs.FSEventStreamStart.restype = ctypes.c_uint8
        cs.FSEventStreamStop.argtypes = (ctypes.c_void_p,)
        cs.FSEventStreamStop.restype = None
        cs.FSEventStreamInvalidate.argtypes = (ctypes.c_void_p,)
        cs.FSEventStreamInvalidate.restype = None
        cs.FSEventStreamRelease.argtypes = (ctypes.c_void_p,)
        cs.FSEventStreamRelease.restype = None

        self._cf = cf
        self._cs = cs
        self._array_callbacks = ctypes.addressof(ctypes.c_byte.in_dll(cf, "kCFTypeArrayCallBacks"))
        self._default_mode = ctypes.c_void_p.in_dll(cf, "kCFRunLoopDefaultMode").value
        self.lock = Lock()
        self.roots = {}
        self._active_paths = ()
        self._rebuild = False
        self._refresh_stream = False
        self._closed = False
        self._pending = set()
        self._run_loop = None
        self._stream = None
        self._wakeup = Event()
        self._callback = self._CALLBACK_TYPE(self._on_events)

    def _wake_loop(self):
        self._wakeup.set()
        if self._run_loop:
            self._cf.CFRunLoopStop(self._run_loop)

    @contextmanager
    def scan(self, fid):
        root_candidate = [None]

        def watch(path, *, metadata=False):
            if metadata or root_candidate[0] is not None:
                return
            try:
                resolved = os.fsencode(os.path.realpath(path))
            except OSError:
                return
            if os.path.isdir(resolved):
                root_candidate[0] = resolved

        yield watch
        with self.lock:
            new_root = root_candidate[0]
            old_root = self.roots.get(fid)
            if new_root is None:
                if fid in self.roots:
                    self.roots.pop(fid, None)
                    self._rebuild = True
                    self._wake_loop()
            elif new_root != old_root:
                self.roots[fid] = new_root
                self._rebuild = True
                self._wake_loop()

    def forget(self, fid):
        with self.lock:
            if self.roots.pop(fid, None) is not None:
                self._rebuild = True
                self._wake_loop()

    def _on_events(self, _stream, _info, num_events, event_paths, event_flags, _event_ids):
        batch = []
        for index in range(num_events):
            raw = event_paths[index]
            if raw:
                batch.append((raw, int(event_flags[index])))
        if not batch:
            return
        with self.lock:
            changed = _match_fsevents(batch, self.roots)
            if changed:
                self._pending.update(changed)
                if any(flags & (FSEVENT_FLAG_ROOT_CHANGED | FSEVENT_FLAG_MOUNT | FSEVENT_FLAG_UNMOUNT)
                       for _, flags in batch):
                    self._refresh_stream = True
                    self._rebuild = True

    def _stop_stream(self):
        if self._stream:
            self._cs.FSEventStreamStop(self._stream)
            self._cs.FSEventStreamInvalidate(self._stream)
            self._cs.FSEventStreamRelease(self._stream)
            self._stream = None
            self._active_paths = ()

    def _rebuild_stream(self, run_loop):
        with self.lock:
            self._rebuild = False
            refresh = self._refresh_stream
            self._refresh_stream = False
            desired = tuple(sorted(set(self.roots.values())))
        if not refresh and desired == self._active_paths and (self._stream or not desired):
            return True
        self._stop_stream()
        if not desired:
            return True
        cf_strings = []
        for raw in desired:
            item = self._cf.CFStringCreateWithBytes(
                None, raw, len(raw), CF_STRING_ENCODING_UTF8, 0,
            )
            if item:
                cf_strings.append(item)
        if len(cf_strings) != len(desired):
            for item in cf_strings:
                self._cf.CFRelease(item)
            return False
        values = (ctypes.c_void_p * len(cf_strings))(*cf_strings)
        array = self._cf.CFArrayCreate(None, values, len(cf_strings), self._array_callbacks)
        for item in cf_strings:
            self._cf.CFRelease(item)
        if not array:
            return False
        flags = (FSEVENT_STREAM_CREATE_FLAG_NO_DEFER | FSEVENT_STREAM_CREATE_FLAG_WATCH_ROOT
                 | FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS)
        stream = self._cs.FSEventStreamCreate(
            None, self._callback, None, array, FSEVENT_STREAM_EVENT_ID_SINCE_NOW, 0.05, flags,
        )
        self._cf.CFRelease(array)
        if not stream:
            return False
        self._cs.FSEventStreamScheduleWithRunLoop(stream, run_loop, self._default_mode)
        if not self._cs.FSEventStreamStart(stream):
            self._cs.FSEventStreamInvalidate(stream)
            self._cs.FSEventStreamRelease(stream)
            return False
        self._stream = stream
        self._active_paths = desired
        with self.lock:
            # SINCE_NOW cannot replay changes made while streams were stopped.
            self._pending.update(self.roots)
        return True

    def run(self, stopping, rescan):
        run_loop = self._cf.CFRunLoopGetCurrent()
        self._cf.CFRetain(run_loop)
        with self.lock:
            self._run_loop = run_loop
            if self.roots:
                self._rebuild = True
        retry_at = None
        retry_delay = 0.2
        try:
            while not stopping.is_set():
                with self.lock:
                    if self._closed:
                        return
                    need_rebuild = self._rebuild
                if need_rebuild or (retry_at is not None and monotonic() >= retry_at):
                    if self._rebuild_stream(run_loop):
                        if retry_at is not None:
                            log.info("FSEvents monitoring recovered")
                        retry_at = None
                        retry_delay = 0.2
                    else:
                        if retry_at is None:
                            log.warning("FSEvents stream unavailable; periodic scans continue while retrying")
                        retry_at = monotonic() + retry_delay
                        retry_delay = min(retry_delay * 2, 5.0)
                if self._stream:
                    self._cf.CFRunLoopRunInMode(self._default_mode, 0.2, 1)
                else:
                    self._wakeup.wait(0.2)
                    self._wakeup.clear()
                with self.lock:
                    changed = set(self._pending)
                    self._pending.clear()
                if changed:
                    rescan(changed)
        finally:
            self._stop_stream()
            with self.lock:
                self._run_loop = None
            self._cf.CFRelease(run_loop)

    def close(self):
        with self.lock:
            self._closed = True
            self._wake_loop()


if sys.platform == "win32":
    from .windows_watch import WindowsWatcher as DirectoryWatcher
else:
    DirectoryWatcher = _FSEventsWatcher if sys.platform == "darwin" else _InotifyWatcher


def create_directory_watcher(enabled):
    """Optional notification helper; the scheduler always retains periodic scans."""
    if enabled:
        try:
            return DirectoryWatcher()
        except (AttributeError, OSError) as error:
            log.warning("File notifications are unavailable; using periodic scans: %s", error)
    return None
