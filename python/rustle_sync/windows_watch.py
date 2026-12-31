# SPDX-License-Identifier: MPL-2.0
"""Windows recursive notification primitive. It requests scans, never deletions.

Selected by DirectoryWatcher on Windows. The daemon remains platform-gated
until its storage and filesystem ports can reconcile only verified share roots.
"""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import logging
import os
from struct import Struct
from threading import Event, Lock
from time import monotonic


log = logging.getLogger(__name__)
_HEADER = Struct("<III")
_BUFFER_SIZE = 65536  # Windows network filesystems reject larger buffers.
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_DIR_ACCESS = 0x00000001 | 0x00000080  # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
_SHARE_ALL = 1 | 2 | 4  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
_OPEN_EXISTING = 3
_OPEN_FLAGS = 0x02000000 | 0x00200000  # BACKUP_SEMANTICS | OPEN_REPARSE_POINT
_OVERLAPPED = 0x40000000
_DIRECTORY = 0x10
_REPARSE_POINT = 0x400
_NOTIFY_MASK = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000010 | 0x00000040 | 0x00000100
_ERROR_IO_INCOMPLETE = 996
_ERROR_IO_PENDING = 997
_ERROR_NOTIFY_ENUM_DIR = 1022
_ERROR_MORE_DATA = 234


def _needs_scan(data):
    """Treat incomplete/malformed notification chains as lost events.

    Do not trust relative paths or interpret actions as filesystem operations.
    Names are only used to suppress known internal scratch/archive churn.
    """
    if not data:
        return True
    offset = 0
    dirty = False
    while True:
        if len(data) - offset < _HEADER.size:
            return True
        next_offset, action, length = _HEADER.unpack_from(data, offset)
        end = offset + _HEADER.size + length
        if action not in (1, 2, 3, 4, 5) or not length or length % 2 or end > len(data):
            return True
        try:
            name = data[offset + _HEADER.size:end].decode("utf-16-le")
        except UnicodeDecodeError:
            return True
        parts = name.split("\\")
        if any(not p or p in (".", "..") or "/" in p or "\0" in p for p in parts):
            return True
        if parts[0] == ".sync":
            if len(parts) == 1 or (len(parts) == 2 and parts[1].casefold() in ("ignorelist", "streamslist")):
                dirty = True
        elif not any(p.startswith(".rustle-sync-") for p in parts):
            dirty = True
        if not next_offset:
            # Allow final record padding only; otherwise there may be unseen entries.
            return dirty or len(data) - end > 3 or any(data[end:])
        if next_offset % 4 or next_offset < _HEADER.size + length or offset + next_offset >= len(data):
            return True
        offset += next_offset


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE)]


class _FileInformation(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD),
                ("created", wintypes.FILETIME), ("accessed", wintypes.FILETIME),
                ("written", wintypes.FILETIME), ("volume", wintypes.DWORD),
                ("sizeHigh", wintypes.DWORD), ("sizeLow", wintypes.DWORD),
                ("links", wintypes.DWORD), ("indexHigh", wintypes.DWORD),
                ("indexLow", wintypes.DWORD)]


class _WindowsAPI:
    def __init__(self):
        if os.name != "nt":
            raise OSError("Windows directory notifications require Windows")
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        self.open = self._bind(dll.CreateFileW, wintypes.HANDLE, wintypes.LPCWSTR,
                              wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
        self.event = self._bind(dll.CreateEventW, wintypes.HANDLE, ctypes.c_void_p,
                               wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
        self.reset = self._bind(dll.ResetEvent, wintypes.BOOL, wintypes.HANDLE)
        self.info = self._bind(dll.GetFileInformationByHandle, wintypes.BOOL, wintypes.HANDLE,
                              ctypes.POINTER(_FileInformation))
        self.read = self._bind(dll.ReadDirectoryChangesW, wintypes.BOOL, wintypes.HANDLE,
                              ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
                              ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_Overlapped), ctypes.c_void_p)
        self.result = self._bind(dll.GetOverlappedResult, wintypes.BOOL, wintypes.HANDLE,
                                ctypes.POINTER(_Overlapped), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL)
        self.cancel = self._bind(dll.CancelIoEx, wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(_Overlapped))
        self.close = self._bind(dll.CloseHandle, wintypes.BOOL, wintypes.HANDLE)

    @staticmethod
    def _bind(function, result, *args):
        function.restype = result
        function.argtypes = args
        return function

    def open_dir(self, path, *, watch=False):
        handle = self.open(path, _DIR_ACCESS if watch else 0x80, _SHARE_ALL, None,
                           _OPEN_EXISTING, _OPEN_FLAGS | (_OVERLAPPED if watch else 0), None)
        if handle == _INVALID_HANDLE or not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        return handle

    def identity(self, handle):
        info = _FileInformation()
        if not self.info(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not info.attributes & _DIRECTORY or info.attributes & _REPARSE_POINT:
            raise OSError("Watch root is not an ordinary directory")
        if not (info.indexHigh or info.indexLow):
            raise OSError("Watch root has no usable file identity")
        return info.volume, info.indexHigh, info.indexLow


class WindowsDirectoryWatch:
    """One overlapped recursive read. The owning thread exclusively uses it."""

    def __init__(self, path):
        self.path = os.fsdecode(path)
        self.api = _WindowsAPI()
        self.handle = None
        self.event = None
        self.pending = False
        self.buffer = (ctypes.c_uint32 * (_BUFFER_SIZE // 4))()
        self.overlapped = _Overlapped()
        try:
            self.handle = self.api.open_dir(self.path, watch=True)
            self.identity = self.api.identity(self.handle)
            self.event = self.api.event(None, True, False, None)
            if not self.event:
                raise ctypes.WinError(ctypes.get_last_error())
            self._arm()
        except BaseException:
            self.close()
            raise

    def _arm(self):
        if not self.api.reset(self.event):
            raise ctypes.WinError(ctypes.get_last_error())
        self.overlapped = _Overlapped(hEvent=self.event)
        if not self.api.read(self.handle, self.buffer, _BUFFER_SIZE, True, _NOTIFY_MASK,
                             None, ctypes.byref(self.overlapped), None):
            error = ctypes.get_last_error()
            if error != _ERROR_IO_PENDING:
                raise ctypes.WinError(error)
        self.pending = True

    def current(self):
        """Reopen by name to detect a moved/replaced/inaccessible watch root."""
        handle = self.api.open_dir(self.path)
        try:
            return self.identity == self.api.identity(handle)
        finally:
            self.api.close(handle)

    def poll(self):
        """None means no completed read; True means a scan is required."""
        length = wintypes.DWORD()
        if not self.api.result(self.handle, ctypes.byref(self.overlapped), ctypes.byref(length), False):
            error = ctypes.get_last_error()
            if error == _ERROR_IO_INCOMPLETE:
                return None
            self.pending = False
            if error not in (_ERROR_NOTIFY_ENUM_DIR, _ERROR_MORE_DATA):
                raise ctypes.WinError(error)
            dirty = True
        else:
            self.pending = False
            dirty = length.value > _BUFFER_SIZE or _needs_scan(ctypes.string_at(self.buffer, length.value))
        # Rearm before notifying the caller, so scans cannot create a watch gap.
        self._arm()
        return dirty

    def close(self):
        if self.pending:
            # CancelIoEx is asynchronous. Drain completion while the buffer,
            # event and OVERLAPPED still exist; ERROR_NOT_FOUND may mean it
            # completed just before the cancellation.
            self.api.cancel(self.handle, ctypes.byref(self.overlapped))
            length = wintypes.DWORD()
            self.api.result(self.handle, ctypes.byref(self.overlapped), ctypes.byref(length), True)
            self.pending = False
        if self.handle:
            self.api.close(self.handle)
            self.handle = None
        if self.event:
            self.api.close(self.event)
            self.event = None


class WindowsWatcher:
    """Root-level rescan hints with bounded retries; same scan/run interface as watch.py."""

    def __init__(self, *, factory=WindowsDirectoryWatch):
        self._factory = factory
        self._lock = Lock()
        self._closed = Event()
        self._wake = Event()
        self._roots = {}
        self._scans = {}

    @contextmanager
    def scan(self, fid):
        root = None
        token = object()
        with self._lock:
            if not self._closed.is_set():
                self._scans[fid] = token

        def watch(path, *, metadata=False):
            nonlocal root
            if not metadata and root is None:
                # The first registered path is the share root. The native
                # read is recursive, so child registrations are unnecessary.
                root = os.fsdecode(path)
                with self._lock:
                    if self._closed.is_set() or self._scans.get(fid) is not token:
                        return
                    previous = self._roots.get(fid)
                    if previous is None or previous[0] != root:
                        # A generation distinguishes a quick pause/resume of
                        # the same path from an uninterrupted registration.
                        self._roots[fid] = (root, token)
                        self._wake.set()

        completed = False
        try:
            yield watch
            completed = True
        finally:
            with self._lock:
                # forget() or a newer scan invalidates the old callback.
                if self._scans.get(fid) is token:
                    self._scans.pop(fid)
                    if completed and root is None and self._roots.pop(fid, None) is not None:
                        self._wake.set()

    def forget(self, fid):
        with self._lock:
            self._scans.pop(fid, None)
            self._roots.pop(fid, None)
            self._wake.set()

    def run(self, stopping, rescan):
        # Handles and overlapped buffers live only on this thread. Avoid
        # WaitForMultipleObjects' 64-handle limit: poll completed reads, then
        # sleep while still accepting immediate registration/cancel wakeups.
        active = {}
        retry = {}
        checked = {}
        try:
            while not (stopping.is_set() or self._closed.is_set()):
                with self._lock:
                    roots = self._roots.copy()
                for fid in set(active) | set(retry):
                    registration = active[fid][0] if fid in active else retry[fid][0]
                    if roots.get(fid) != registration:
                        if fid in active:
                            active.pop(fid)[1].close()
                        retry.pop(fid, None)
                        checked.pop(fid, None)
                dirty = set()
                now = monotonic()
                for fid, registration in roots.items():
                    path, _ = registration
                    if stopping.is_set() or self._closed.is_set():
                        break
                    if fid not in active:
                        previous = retry.get(fid)
                        if previous is not None and now < previous[1]:
                            continue
                        try:
                            active[fid] = (registration, self._factory(path))
                        except OSError as error:
                            delay = 0.2 if previous is None else min(previous[2] * 2, 5)
                            retry[fid] = (registration, now + delay, delay)
                            if previous is None:
                                log.warning("Windows notification root unavailable; periodic scans continue: %s", error)
                                dirty.add(fid)
                            continue
                        retry.pop(fid, None)
                        checked[fid] = now
                        # Kernel monitoring started after registration, so
                        # request a fresh scan to cover that registration gap.
                        dirty.add(fid)
                    watcher = active[fid][1]
                    try:
                        if now - checked[fid] >= 1:
                            if not watcher.current():
                                raise OSError("Watch root identity changed")
                            checked[fid] = now
                        if watcher.poll():
                            dirty.add(fid)
                    except OSError as error:
                        active.pop(fid)[1].close()
                        checked.pop(fid, None)
                        retry[fid] = (registration, now + 0.2, 0.2)
                        dirty.add(fid)
                        log.warning("Windows notification root lost; periodic scans continue: %s", error)
                if dirty and not (stopping.is_set() or self._closed.is_set()):
                    with self._lock:
                        dirty = {fid for fid in dirty if self._roots.get(fid) == roots[fid]}
                    if dirty:
                        rescan(dirty)
                self._wake.wait(0.1)
                self._wake.clear()
        finally:
            for _, watcher in active.values():
                watcher.close()

    def close(self):
        # Never close a handle from a different thread while a read is in flight.
        with self._lock:
            self._closed.set()
            self._roots.clear()
            self._scans.clear()
            self._wake.set()
