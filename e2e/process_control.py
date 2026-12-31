# SPDX-License-Identifier: MPL-2.0

"""Endpoint lifecycle primitives for the shared black-box runner.

A graceful stop is not interchangeable with a forced process termination.
On Windows, SIGTERM/terminate() forcibly exits a child; a console control
event addressed to the child process group is the graceful stop request.
"""
import signal
import subprocess
import sys


def _ensure_console():
    """Attach a console before launching groups, including from a CI service."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetConsoleCP.argtypes = ()
    kernel32.GetConsoleCP.restype = wintypes.UINT
    kernel32.AllocConsole.argtypes = ()
    kernel32.AllocConsole.restype = wintypes.BOOL
    if not kernel32.GetConsoleCP() and not kernel32.AllocConsole():
        raise ctypes.WinError(ctypes.get_last_error())


def start_endpoint(command, **kwargs):
    """Launch an endpoint in its own Windows console group, not our group."""
    if sys.platform != "win32":
        return subprocess.Popen(command, **kwargs)
    _ensure_console()
    process = subprocess.Popen(
        command, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP, **kwargs,
    )
    # Refuse to send a group control event to an arbitrary Popen object.
    process.rustle_e2e_console_group = True
    return process


def request_graceful_stop(process):
    """Request shutdown of just the owned endpoint (never the test runner)."""
    if process.poll() is not None:
        return
    if sys.platform == "win32":
        if not getattr(process, "rustle_e2e_console_group", False):
            raise RuntimeError("Windows graceful shutdown needs an owned endpoint console group")
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        process.terminate()


def stop_endpoint(process, *, timeout=8, on_forced=None):
    """Wait for graceful exit, or clean up forcibly and report that outcome.

    Return True only for forced fallback; propagate any failure in delivering
    a graceful stop after cleaning up the owned process. The caller decides
    whether forced termination is allowed for that test's contract.
    """
    if process.poll() is not None:
        return False
    try:
        request_graceful_stop(process)
        process.wait(timeout=timeout)
        return False
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=8)
        if on_forced is not None:
            on_forced()
        return True
    except BaseException:
        # Keep fixture cleanup bounded even if signaling failed.
        if process.poll() is None:
            process.kill()
            process.wait(timeout=8)
        raise
