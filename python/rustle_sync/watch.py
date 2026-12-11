# SPDX-License-Identifier: MPL-2.0

"""Turn Linux inotify events into requests to rescan shared folders."""

from collections import defaultdict
from contextlib import contextmanager
import ctypes
import errno
import logging
import os
import select
from struct import Struct
from threading import Lock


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


class DirectoryWatcher:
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
                    if (metadata and name in (b"", b"IgnoreList")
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
