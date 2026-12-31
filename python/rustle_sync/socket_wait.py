# SPDX-License-Identifier: MPL-2.0

"""Connected socket waits that never consume a pending record."""

import math
import os
import select
import time


if os.name == "nt":
    # WSAPOLLFD uses pointer-sized SOCKET and two signed shorts. Use
    # WSAGetLastError (not GetLastError) for Winsock errors.
    import ctypes

    class _WSAPOLLFD(ctypes.Structure):
        _fields_ = [("fd", ctypes.c_size_t), ("events", ctypes.c_short),
                    ("revents", ctypes.c_short)]

    _ws2 = ctypes.WinDLL("ws2_32")
    _ws2.WSAPoll.argtypes = [ctypes.POINTER(_WSAPOLLFD), ctypes.c_ulong, ctypes.c_int]
    _ws2.WSAPoll.restype = ctypes.c_int
    _ws2.WSAGetLastError.argtypes = []
    _ws2.WSAGetLastError.restype = ctypes.c_int
    _READ = 0x100  # POLLRDNORM
    _WRITE = 0x10  # POLLWRNORM
    _TERMINAL = 0x01 | 0x02 | 0x04  # POLLERR | POLLHUP | POLLNVAL

    def _poll_windows(sock, interest, wait):
        fd = _WSAPOLLFD(sock.fileno(), interest, 0)
        millis = min(math.ceil(wait * 1000), 2**31 - 1)
        if _ws2.WSAPoll(ctypes.byref(fd), 1, millis) == -1:
            raise ctypes.WinError(_ws2.WSAGetLastError())
        return fd.revents


def connection_alive(sock):
    """A status-only Relay ownership probe, safe during another thread's read.

    An unread record is not a disconnect. Poll failure is not affirmative
    evidence that an existing registration can be replaced. The owner still
    handles ordinary EOF if the platform does not report a hangup flag.
    """
    if sock.fileno() < 0:
        return False
    try:
        if os.name == "nt":
            return not bool(_poll_windows(sock, _READ, 0) & _TERMINAL)
        poller = select.poll()
        poller.register(sock, select.POLLHUP | select.POLLERR | select.POLLNVAL)
        return not any(events & (select.POLLHUP | select.POLLERR | select.POLLNVAL)
                       for _, events in poller.poll(0))
    except (OSError, ValueError):
        return True


def wait_socket_until(sock, deadline, *, write=False, cancelled=None):
    """Return readiness (including terminal events), or False at deadline.

    No socket mode/timeout changes and no reads. A caller remains responsible
    for handling EOF/reset and for serializing reads. The optional
    cancellation callback is checked at most 250 ms apart while idle.
    """
    while True:
        if cancelled is not None and cancelled():
            raise InterruptedError("socket wait cancelled")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        wait = min(remaining, 0.25) if cancelled is not None else remaining
        try:
            if os.name == "nt":
                ready = bool(_poll_windows(sock, _WRITE if write else _READ, wait))
            else:
                readable, writable, _ = select.select(
                    [] if write else [sock], [sock] if write else [], [], wait)
                ready = bool(readable or writable)
        except InterruptedError:
            continue
        if ready:
            if cancelled is not None and cancelled():
                raise InterruptedError("socket wait cancelled")
            return True


def wait_readable(sock, timeout):
    return wait_socket_until(sock, time.monotonic() + timeout)
