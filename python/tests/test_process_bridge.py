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

    def test_missing_child_fails(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(FileNotFoundError):
                with bridge.process_bridge([str(Path(root) / "not-a-command")]):
                    self.fail("missing process started")


if __name__ == "__main__":
    unittest.main()
