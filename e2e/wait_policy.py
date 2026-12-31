# SPDX-License-Identifier: MPL-2.0

"""Run-scoped overrides for readiness, sync, and observation waits."""

from contextlib import contextmanager
from contextvars import ContextVar


_overrides = ContextVar("e2e_wait_overrides", default=(None, None))


@contextmanager
def wait_overrides(*, timeout=None, quiet_time=None):
    token = _overrides.set((timeout, quiet_time))
    try:
        yield
    finally:
        _overrides.reset(token)


def wait_limit(default):
    timeout, _ = _overrides.get()
    return default if timeout is None else max(default, timeout)


def quiet_window(default):
    _, quiet_time = _overrides.get()
    return default if quiet_time is None else quiet_time
