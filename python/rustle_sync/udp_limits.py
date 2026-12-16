# SPDX-License-Identifier: MPL-2.0
"""Bound datagram work across source addresses."""

import time
from threading import Lock


class ResponseBudget:
    """Fixed one-second per-IP and total budgets with bounded state."""

    def __init__(self, *, per_ip=32, total=512, clock=time.monotonic):
        self._now = clock
        self._epoch = int(clock())
        self._per_ip = per_ip
        self._total = total
        self._used = 0
        self._sources = {}
        self._lock = Lock()

    def allow(self, ip):
        now = int(self._now())
        with self._lock:
            if now != self._epoch:
                self._epoch = now
                self._used = 0
                self._sources.clear()
            used = self._sources.get(ip, 0)
            if self._used >= self._total or used >= self._per_ip:
                return False
            self._used += 1
            self._sources[ip] = used + 1
            return True
