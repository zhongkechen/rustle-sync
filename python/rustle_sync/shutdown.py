# SPDX-License-Identifier: MPL-2.0

"""Portable graceful-stop requests; the daemon main loop owns cleanup."""

import signal
import sys


def install_handlers():
    requested = False

    def stopped(*_):
        # Signal handlers can interrupt the main thread while it holds the
        # Event's lock. Do not acquire that lock here.
        nonlocal requested
        requested = True

    signal.signal(signal.SIGINT, stopped)
    signal.signal(signal.SIGTERM, stopped)
    if sys.platform == "win32":
        # CTRL_BREAK_EVENT is delivered to one owned console process group.
        # TerminateProcess (Popen.terminate on Windows) is not graceful.
        signal.signal(signal.SIGBREAK, stopped)
    return lambda: requested


def wait_for_stop(stopping, requested):
    # Python <=3.13 cannot interrupt an indefinite Windows wait to
    # dispatch the Python signal handler. Poll from the main thread so
    # both an external stop request and a daemon-requested stop are handled.
    while not requested() and not stopping.wait(0.2):
        pass
    stopping.set()
