# SPDX-License-Identifier: MPL-2.0

import importlib.util
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

# Same production module used by the direct CLI, independent of other
# Python backend imports that have not yet been ported to Windows.
spec = importlib.util.spec_from_file_location(
    "process_bridge", Path(__file__).resolve().parents[1] / "rustle_sync" / "process_bridge.py"
)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class ProcessBridgeTests(unittest.TestCase):
    def test_bidirectional_bytes_and_half_close(self):
        data = bytes(range(251)) * 5000
        child = [sys.executable, "-c", """
import sys
while data := sys.stdin.buffer.read1(16384):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
sys.stdout.buffer.write(b'EOF')
sys.stdout.buffer.flush()
"""]
        with bridge.process_bridge(child) as sock:
            sock.settimeout(5)
            errors = []

            def send():
                try:
                    sock.sendall(data)
                    sock.shutdown(socket.SHUT_WR)
                except OSError as error:
                    errors.append(error)

            writer = threading.Thread(target=send, daemon=True)
            writer.start()
            received = bytearray()
            while chunk := sock.recv(65536):
                received.extend(chunk)
            writer.join(5)
            self.assertFalse(writer.is_alive())
            self.assertFalse(errors)
            self.assertEqual(received, data + b"EOF")

    def test_early_child_exit(self):
        with bridge.process_bridge([sys.executable, "-c", "raise SystemExit(23)"]) as sock:
            sock.settimeout(5)
            self.assertEqual(sock.recv(1), b"")

    def test_cancel_with_pending_child_output(self):
        child = [sys.executable, "-c", """
import sys
sys.stdout.buffer.write(b'R')
sys.stdout.buffer.flush()
while True:
    sys.stdout.buffer.write(bytes(16384))
    sys.stdout.buffer.flush()
"""]
        # Observe the actual spawned process, not a stubbed return value.
        real_popen = subprocess.Popen
        children = []

        def capture(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            children.append(process)
            return process

        with patch.object(bridge.subprocess, "Popen", side_effect=capture):
            with bridge.process_bridge(child) as sock:
                sock.settimeout(5)
                self.assertEqual(sock.recv(1), b"R")
                started = time.monotonic()
            self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())
        self.assertTrue(children[0].stdin.closed)
        self.assertTrue(children[0].stdout.closed)

    def test_cancellation_wakes_worker_endpoint_directly(self):
        # Model a peer-side shutdown that does not wake a recv already
        # blocked on the worker side (the suspected macOS cleanup race). All
        # socket and subprocess I/O remain real; suppress only the application's
        # shutdown call until cleanup has joined both workers.
        real_pair = socket.socketpair
        real_shutdown = bridge._shutdown
        local = []

        def capture_pair(*args, **kwargs):
            pair = real_pair(*args, **kwargs)
            local.append(pair[0])
            return pair

        def shutdown(sock, direction):
            if sock is not local[0]:
                real_shutdown(sock, direction)

        with patch.object(bridge.socket, "socketpair", side_effect=capture_pair), \
             patch.object(bridge, "_shutdown", side_effect=shutdown):
            with bridge.process_bridge([sys.executable, "-c", "raise SystemExit(23)"]) as sock:
                sock.settimeout(5)
                self.assertEqual(sock.recv(1), b"")

    def test_cancellation_without_socket_shutdown_wakeup(self):
        # Even shutdown on a duplicate of the blocked socket may not wake
        # Winsock I/O. Suppress full shutdown only, leaving the genuine
        # orderly EOF and all child/socket transfers intact.
        real_shutdown = bridge._shutdown

        def shutdown(sock, direction):
            if direction != socket.SHUT_RDWR:
                real_shutdown(sock, direction)

        for script, expected in (
            ("raise SystemExit(23)", b""),
            ("import sys; sys.stdout.buffer.write(b'R'); sys.stdout.buffer.flush();"
             "\nwhile True: sys.stdout.buffer.write(bytes(16384)); sys.stdout.buffer.flush()",
             b"R"),
        ):
            with self.subTest(expected=expected):
                real_popen = subprocess.Popen
                children = []

                def capture(*args, **kwargs):
                    process = real_popen(*args, **kwargs)
                    children.append(process)
                    return process

                with patch.object(bridge, "_shutdown", side_effect=shutdown), \
                     patch.object(bridge.subprocess, "Popen", side_effect=capture):
                    with bridge.process_bridge([sys.executable, "-c", script]) as sock:
                        sock.settimeout(5)
                        self.assertEqual(sock.recv(1), expected)
                        started = time.monotonic()
                    self.assertLess(time.monotonic() - started, 5)
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll())
                self.assertTrue(children[0].stdin.closed)
                self.assertTrue(children[0].stdout.closed)

    def test_idle_poll_preserves_backpressured_data(self):
        data = bytes(range(251)) * 5000
        child = [sys.executable, "-c", """
import sys
sys.stdout.buffer.write(b'R')
sys.stdout.buffer.flush()
while data := sys.stdin.buffer.read1(16384):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
"""]
        real_pair = socket.socketpair

        def bounded_pair(*args, **kwargs):
            local, worker = real_pair(*args, **kwargs)
            worker.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            return local, worker

        with patch.object(bridge.socket, "socketpair", side_effect=bounded_pair):
            with bridge.process_bridge(child) as sock:
                sock.settimeout(5)
                self.assertEqual(sock.recv(1), b"R")
                # Idle for more than one cancellation poll before input;
                # then allow the socket send buffer to fill before reading.
                time.sleep(0.6)
                errors = []

                def send():
                    try:
                        sock.sendall(data)
                        sock.shutdown(socket.SHUT_WR)
                    except OSError as error:
                        errors.append(error)

                writer = threading.Thread(target=send, daemon=True)
                writer.start()
                time.sleep(0.6)
                received = bytearray()
                while chunk := sock.recv(65536):
                    received.extend(chunk)
                writer.join(5)
                self.assertFalse(writer.is_alive())
                self.assertFalse(errors)
                self.assertEqual(received, data)

    def test_missing_child_fails(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(FileNotFoundError):
                with bridge.process_bridge([str(Path(root) / "not-a-command")]):
                    self.fail("missing process started")


if __name__ == "__main__":
    unittest.main()
