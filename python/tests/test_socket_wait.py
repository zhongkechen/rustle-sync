# SPDX-License-Identifier: MPL-2.0

"""Real sockets for deadline/cancellation, liveness, and bridge traffic."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import struct
from threading import Event
import time
import unittest

# The native foundation workflow loads the production module directly:
# full package imports still require remaining Windows daemon changes.
path = Path(__file__).resolve().parents[1] / "rustle_sync" / "socket_wait.py"
spec = importlib.util.spec_from_file_location("rustle_socket_wait", path)
socket_wait = importlib.util.module_from_spec(spec)
spec.loader.exec_module(socket_wait)


def tcp_pair():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        left = socket.create_connection(listener.getsockname(), timeout=5)
        try:
            right, _ = listener.accept()
            right.settimeout(5)
        except BaseException:
            left.close()
            raise
    return left, right


class SocketWaitTests(unittest.TestCase):
    def test_timeout_and_cancel_pending_wait(self):
        left, right = tcp_pair()
        with left, right, ThreadPoolExecutor(max_workers=1) as pool:
            start = time.monotonic()
            self.assertFalse(socket_wait.wait_readable(left, 0.04))
            self.assertGreaterEqual(time.monotonic() - start, 0.04)
            ready, cancel = Event(), Event()

            def blocked():
                ready.set()
                return socket_wait.wait_socket_until(
                    left, time.monotonic() + 8, cancelled=cancel.is_set)

            future = pool.submit(blocked)
            self.assertTrue(ready.wait(2))
            time.sleep(0.05)
            self.assertFalse(future.done())
            start = time.monotonic()
            cancel.set()
            with self.assertRaises(InterruptedError):
                future.result(timeout=2)
            self.assertLess(time.monotonic() - start, 2)
            self.assertEqual(left.gettimeout(), 5)

    def test_live_registration_preserves_unread_data_and_reset_wakes_waiter(self):
        left, right = tcp_pair()
        with left, right:
            self.assertTrue(socket_wait.connection_alive(left))
            right.sendall(b"unread record")
            self.assertTrue(socket_wait.wait_readable(left, 2))
            for _ in range(10):
                self.assertTrue(socket_wait.connection_alive(left))
            self.assertEqual(left.gettimeout(), 5)
            buf = bytearray()
            while len(buf) < 13:
                chunk = left.recv(13 - len(buf))
                self.assertTrue(chunk)
                buf.extend(chunk)
            self.assertEqual(buf, b"unread record")
            right.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("HH" if os.name == "nt" else "ii", 1, 0))
            right.close()
            self.assertTrue(socket_wait.wait_readable(left, 2))
            self.assertFalse(socket_wait.connection_alive(left))
            with self.assertRaises((ConnectionResetError, ConnectionAbortedError)):
                left.recv(1)

    def test_bridge_payload_slow_reader_and_orderly_half_close(self):
        payload = hashlib.shake_256(b"forward").digest(2 * 1024 * 1024)
        expected = hashlib.sha256(payload).digest()
        reverse = hashlib.shake_256(b"reverse").digest(2 * 1024 * 1024)
        reverse_digest = hashlib.sha256(reverse).digest()
        with ThreadPoolExecutor(max_workers=1) as pool:
            app, bridge = socket.socketpair()
            with app, bridge:
                for endpoint in (app, bridge):
                    endpoint.settimeout(5)
                    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 64 * 1024)
                    self.assertLess(endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF), len(payload))
                self.assertTrue(socket_wait.wait_socket_until(
                    app, time.monotonic() + 2, write=True))

                def receive():
                    total = 0
                    digest = hashlib.sha256()
                    while True:
                        self.assertTrue(socket_wait.wait_readable(bridge, 2))
                        data = bridge.recv(8192)
                        if not data:
                            break
                        total += len(data)
                        digest.update(data)
                        time.sleep(0.0001)
                    self.assertEqual((total, digest.digest()), (len(payload), expected))
                    bridge.sendall(reverse)
                    bridge.shutdown(socket.SHUT_WR)

                worker = pool.submit(receive)
                app.sendall(payload)
                app.shutdown(socket.SHUT_WR)
                total = 0
                digest = hashlib.sha256()
                while True:
                    self.assertTrue(socket_wait.wait_readable(app, 2))
                    data = app.recv(8192)
                    if not data:
                        break
                    total += len(data)
                    digest.update(data)
                self.assertEqual((total, digest.digest()), (len(reverse), reverse_digest))
                worker.result(timeout=5)

    def test_repeated_half_close_preserves_reverse_direction(self):
        for _ in range(24):
            left, right = tcp_pair()
            with left, right:
                right.shutdown(socket.SHUT_WR)
                self.assertTrue(socket_wait.wait_readable(left, 2))
                self.assertEqual(left.recv(1, socket.MSG_PEEK), b"")
                left.sendall(b"reply")
                data = bytearray()
                while len(data) < 5:
                    chunk = right.recv(5 - len(data))
                    self.assertTrue(chunk)
                    data.extend(chunk)
                self.assertEqual(data, b"reply")


if __name__ == "__main__":
    unittest.main()
