# SPDX-License-Identifier: MPL-2.0

"""Run real child processes, not simulated signal-delivery outcomes."""
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from process_control import request_graceful_stop, start_endpoint, stop_endpoint

CHILD = r"""
from pathlib import Path
import signal
import socket
import sys
import threading

sys.path.insert(0, sys.argv[4])
from shutdown import install_handlers, wait_for_stop

ready, stopped = map(Path, sys.argv[1:3])
stopping = threading.Event()
if sys.argv[3] == "ignore":
    signal.signal(signal.SIGBREAK if sys.platform == "win32" else signal.SIGTERM, lambda *_: None)
    requested = lambda: False
else:
    requested = install_handlers()

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    ready.write_text(str(listener.getsockname()[1]), encoding="ascii")
    wait_for_stop(stopping, requested)
    stopped.write_text("flushed", encoding="utf-8")
"""


class ProcessControlTests(unittest.TestCase):
    def child(self, name, *, ignore=False, rust_probe=None):
        # Include spaces and Unicode in the real argument paths.
        root = Path(self.enterContext(TemporaryDirectory(prefix=f"{name} 资料 ")))
        ready, stopped = root / "ready", root / "stopped"
        if rust_probe is not None:
            command = [str(rust_probe), str(ready), str(stopped)]
        else:
            source = Path(__file__).resolve().parents[2] / "python" / "rustle_sync"
            command = [sys.executable, "-c", CHILD, str(ready), str(stopped),
                       "ignore" if ignore else "handle", str(source)]
        process = start_endpoint(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)

        def clean():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=8)

        self.addCleanup(clean)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(f"Child exited before readiness: {process.returncode}")
            try:
                port = int(ready.read_text(encoding="ascii"))
            except (OSError, ValueError):
                time.sleep(0.02)
            else:
                if port > 0:
                    return process, stopped, port
        self.fail("Child did not publish its listener port")

    def assert_port_released(self, port):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", port))
            listener.listen()

    def test_graceful_stop_flushes_and_does_not_stop_other_endpoint(self):
        process, stopped, port = self.child("stop")
        other, other_stopped, _ = self.child("survivor")
        self.assertFalse(stop_endpoint(process))
        self.assertEqual(process.returncode, 0)
        self.assertEqual(stopped.read_text(encoding="utf-8"), "flushed")
        self.assert_port_released(port)
        self.assertIsNone(other.poll())
        self.assertFalse(other_stopped.exists())
        # This direct request is used by shutdown-contract checks that must
        # observe exit code 0, without a forced fallback.
        request_graceful_stop(other)
        self.assertEqual(other.wait(timeout=8), 0)
        self.assertTrue(other_stopped.exists())

    def test_forced_crash_never_runs_graceful_handler(self):
        process, stopped, port = self.child("crash")
        process.kill()
        process.wait(timeout=8)
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse(stopped.exists())
        self.assert_port_released(port)

    def test_unresponsive_child_is_reaped_and_forced_fallback_is_visible(self):
        process, stopped, port = self.child("unresponsive", ignore=True)
        forced = []
        self.assertTrue(stop_endpoint(process, timeout=0.2, on_forced=lambda: forced.append(True)))
        self.assertEqual(forced, [True])
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse(stopped.exists())
        self.assert_port_released(port)

    if sys.platform == "win32":
        def test_actual_rust_console_handler_and_forced_termination(self):
            root = Path(self.enterContext(TemporaryDirectory(prefix="Rust 资料 ")))
            fixture = Path(__file__).resolve().parent / "fixtures" / "windows_shutdown_probe.rs"
            executable = root / "shutdown probe.exe"
            subprocess.run(["rustc", "--edition=2021", "--target=x86_64-pc-windows-msvc",
                            str(fixture), "-o", str(executable)],
                           check=True, timeout=120)
            process, stopped, port = self.child("rust stop", rust_probe=executable)
            other, other_stopped, other_port = self.child("rust crash", rust_probe=executable)
            self.assertFalse(stop_endpoint(process))
            self.assertEqual(process.returncode, 0)
            self.assertEqual(stopped.read_text(encoding="utf-8"), "flushed")
            self.assert_port_released(port)
            self.assertIsNone(other.poll())
            other.kill()
            other.wait(timeout=8)
            self.assertNotEqual(other.returncode, 0)
            self.assertFalse(other_stopped.exists())
            self.assert_port_released(other_port)
