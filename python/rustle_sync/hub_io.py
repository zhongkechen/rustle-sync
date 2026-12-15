# SPDX-License-Identifier: MPL-2.0

"""Shared self-hosted service admission and bounded frame I/O."""

from contextlib import suppress
from ipaddress import ip_address
from queue import Empty, Full, Queue
import socket
import socketserver
from threading import Event, Lock, Thread
from time import monotonic


class ConnectionBudget:
    def __init__(self, total_limit, per_ip):
        self.total_limit, self.per_ip = total_limit, per_ip
        self._lock = Lock()
        self._active = 0
        self._ips = {}

    @staticmethod
    def key(address):
        ip = ip_address(address.split("%", 1)[0])
        return getattr(ip, "ipv4_mapped", None) or ip

    def acquire(self, address):
        ip = self.key(address)
        with self._lock:
            count = self._ips.get(ip, 0)
            if self._active >= self.total_limit or count >= self.per_ip:
                return False
            self._active += 1
            self._ips[ip] = count + 1
            return True

    def release(self, address):
        ip = self.key(address)
        with self._lock:
            self._active -= 1
            self._ips[ip] -= 1
            if not self._ips[ip]:
                del self._ips[ip]


class BoundedTCPServer(socketserver.ThreadingTCPServer):
    def process_request(self, request, client_address):
        ip = client_address[0]
        if not self.budget.acquire(ip):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.budget.release(ip)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.budget.release(client_address[0])


class Output:
    def __init__(self, sock, limit):
        self.sock = sock
        self.closed = Event()
        self.queue = Queue(maxsize=limit)
        Thread(target=self._drain, name="rustle-hub-output", daemon=True).start()

    def send(self, data):
        if self.closed.is_set():
            return False
        try:
            self.queue.put_nowait(data)
            return True
        except Full:
            self.close()
            return False

    def close(self):
        self.closed.set()
        with suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)

    def _drain(self):
        try:
            while not self.closed.is_set():
                try:
                    item = self.queue.get(timeout=1)
                except Empty:
                    continue
                if not self.closed.is_set():
                    self.sock.sendall(item)
        except OSError:
            # A partial output record cannot be repaired safely.
            pass
        finally:
            self.close()


def keepalive(sock):
    for level, option, value in (
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPIDLE", None), 120),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL", None), 15),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPCNT", None), 3),
    ):
        if option is not None:
            with suppress(OSError):
                sock.setsockopt(level, option, value)


def records(sock, stopping, output, header, size_of, *, idle=None,
            initial=15.0, frame_timeout=15.0):
    """Yield complete records, retaining bytes across transient read timeouts."""
    buffer = bytearray()
    partial_since = None
    start = last = monotonic()
    first = True
    while not stopping.is_set() and not output.closed.is_set():
        now = monotonic()
        if ((partial_since is not None and now - partial_since >= frame_timeout)
                or (first and now - start >= initial)
                or (idle is not None and now - last >= idle)):
            return
        try:
            chunk = sock.recv(16 * 1024)
        except TimeoutError:
            continue
        if not chunk:
            return
        last = monotonic()
        if not buffer:
            partial_since = last
        buffer.extend(chunk)
        while len(buffer) >= header:
            size = size_of(buffer)
            if len(buffer) < size:
                break
            data = bytes(buffer[:size])
            del buffer[:size]
            first = False
            partial_since = last if buffer else None
            yield data
