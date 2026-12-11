# SPDX-License-Identifier: MPL-2.0

"""A shared byte budget for one direction of peer TCP traffic."""

from collections import deque
from threading import Condition
import time


IO_CHUNK = 64 * 1024


class TransferInterrupted(OSError):
    pass


class RateLimiter:
    def __init__(self):
        self.limit = -1  # KiB/s, with 0 reserved for a file direction paused by the schedule.
        self._condition = Condition()
        self._waiters = deque()
        self._credit = 0.0
        self._updated = time.monotonic()

    def chunk_size(self):
        limit = self.limit
        return min(IO_CHUNK, limit * 1024 // 8) if limit > 0 else IO_CHUNK

    def _refill(self):
        now = time.monotonic()
        self._credit = min(self.chunk_size(), self._credit + (now - self._updated) * self.limit * 1024)
        self._updated = now

    def set_limit(self, limit):
        with self._condition:
            if limit == self.limit:
                return
            if self.limit > 0:
                self._refill()
            else:
                self._updated = time.monotonic()
            self.limit = limit
            self._credit = min(self._credit, self.chunk_size()) if limit > 0 else 0.0
            self._condition.notify_all()

    def wake(self):
        with self._condition:
            self._condition.notify_all()

    def acquire(self, maximum, cancelled):
        with self._condition:
            if cancelled.is_set():
                raise TransferInterrupted("Peer transfer interrupted")
            if self.limit <= 0:
                return maximum
            waiter = object()
            self._waiters.append(waiter)
            try:
                while not cancelled.is_set():
                    if self.limit <= 0:
                        return maximum
                    if self._waiters[0] is not waiter:
                        self._condition.wait()
                        continue
                    self._refill()
                    size = min(maximum, self.chunk_size())
                    if self._credit >= size:
                        self._credit -= size
                        return size
                    self._condition.wait((size - self._credit) / (self.limit * 1024))
                raise TransferInterrupted("Peer transfer interrupted")
            finally:
                self._waiters.remove(waiter)
                self._condition.notify_all()
