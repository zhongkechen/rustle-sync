# SPDX-License-Identifier: MPL-2.0

"""Shared local-clock and weekly rule selection fixtures."""

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import json
import socket
from tempfile import TemporaryDirectory
from threading import Event
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
import time
import unittest
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# Load just the scheduling module, not the unsupported Windows daemon or
# its third-party dependencies, for the native Windows foundation check.
ROOT = Path(__file__).resolve().parents[2]
spec = spec_from_file_location("schedule_under_test", ROOT / "python/rustle_sync/schedule.py")
schedule = module_from_spec(spec)
sys.modules[spec.name] = schedule
spec.loader.exec_module(schedule)

sys.path.insert(0, str(ROOT / 'python'))
from rustle_sync.bandwidth import RateLimiter

RULES = tuple(schedule.ScheduleRule(day, start, end, marker, -1)
              for day, start, end, marker in
              [(6, 23, 24, 1), (0, 0, 1, 2), (0, 8, 9, 3), (6, 1, 2, 4), (6, 2, 3, 5)])


def vectors():
    for line in (ROOT / "rust/src/local_clock_vectors.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            yield list(map(int, line.split()))


class LocalClockTests(unittest.TestCase):
    def check_vector(self, vector, local):
        _, _, _, _, _, offset, day, hour, marker = vector
        self.assertEqual(local.utcoffset(), timedelta(minutes=offset))
        self.assertEqual((local.weekday(), local.hour), (day, hour))
        rule = schedule.current_rule(True, RULES, local.timetuple)
        self.assertEqual(0 if rule is None else rule.down_limit, marker)

    def test_shared_civil_time_vectors(self):
        for vector in vectors():
            with self.subTest(vector=vector):
                utc = datetime(*vector[:5], tzinfo=timezone.utc)
                self.check_vector(vector, utc.astimezone(timezone(timedelta(minutes=vector[5]))))

    def test_zoneinfo_dst_vectors(self):
        try:
            zone = ZoneInfo("America/Los_Angeles")
        except ZoneInfoNotFoundError:
            self.skipTest("IANA timezone database unavailable on this host")
        for vector in vectors():
            with self.subTest(vector=vector):
                utc = datetime(*vector[:5], tzinfo=timezone.utc)
                self.check_vector(vector, utc.astimezone(zone))

    def test_host_local_clock(self):
        # Compare the actual Python wall-clock reading to the OS-local
        # datetime conversion of the same instant, irrespective of host TZ.
        instant = time.time()
        actual = time.localtime(instant)
        expected = datetime.fromtimestamp(instant)
        self.assertEqual((actual.tm_wday, actual.tm_hour), (expected.weekday(), expected.hour))
        selected = schedule.current_rule(True, RULES, lambda: actual)
        self.assertEqual(selected, next((rule for rule in RULES
                                         if rule.day == expected.weekday()
                                         and rule.start <= expected.hour < rule.end), None))

    def test_no_rules_disabled_and_unavailable_clock(self):
        for error in (OSError, OverflowError, ValueError):
            def fail():
                raise error("clock not available")
            self.assertIsNone(schedule.current_rule(True, RULES, fail))
        def unused():
            self.fail("clock should not be read")
        self.assertIsNone(schedule.current_rule(False, RULES, unused))
        self.assertIsNone(schedule.current_rule(True, (), unused))


    def test_weekly_policy_drives_real_socket_and_reloaded_schedule(self):
        # Anchor rule selection to the real host clock, then supply future
        # civil hours deterministically without changing the system clock.
        now = time.localtime()
        anchor = now.tm_wday * 24 + now.tm_hour

        def civil(offset):
            hour = (anchor + offset) % 168
            return time.struct_time((2024, 1, 1, hour % 24, 0, 0, hour // 24, 1, -1))

        rules = tuple(schedule.ScheduleRule(hour // 24, hour % 24, hour % 24 + 1, down, up)
                      for offset, down, up in [(0, 0, 64), (1, 64, 0), (2, 0, 0)]
                      for hour in [(anchor + offset) % 168])
        def transfer(limiter, policy, uploading, allowed):
            # An actual bounded loopback content fixture, not the disabled
            # Windows daemon. As in the daemon, zero direction limit/manual
            # pause refuses content before acquisition; metadata/control
            # traffic is a separate concern.
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                with socket.create_connection(listener.getsockname(), timeout=2) as sender:
                    receiver, _ = listener.accept()
                    with receiver:
                        receiver.settimeout(0.15)
                        self.assertEqual(not policy.paused and limiter.limit != 0, allowed,
                                         "upload" if uploading else "download")
                        payload = b"z" * 4096
                        if allowed:
                            cancelled = Event()
                            pending = memoryview(payload)
                            while pending:
                                n = limiter.acquire(len(pending), cancelled)
                                sender.sendall(pending[:n])
                                pending = pending[n:]
                            actual = bytearray()
                            while len(actual) < len(payload):
                                received = receiver.recv(len(payload) - len(actual))
                                self.assertTrue(received)
                                actual.extend(received)
                            self.assertEqual(actual, payload)
                            limiter.record(len(actual))
                        else:
                            with self.assertRaises(TimeoutError):
                                receiver.recv(1)

        def check(rules, limiters, offset, manual, down, up):
            policy = schedule.effective_policy(True, rules, lambda: civil(offset), 32, 48, manual)
            self.assertEqual((policy.download, policy.upload), (down, up))
            self.assertEqual(policy.paused, manual or down == up == 0)
            self.assertEqual(policy.schedule_paused, down == up == 0)
            for limiter, uploading, limit in zip(limiters, (False, True), (down, up)):
                limiter.set_limit(limit)
                transfer(limiter, policy, uploading, not manual and limit != 0)

        initial = schedule.effective_policy(True, rules, lambda: now, 32, 48, False)
        self.assertEqual((initial.download, initial.upload), (0, 64))
        limiters = RateLimiter(), RateLimiter()
        check(rules, limiters, 0, False, 0, 64)
        check(rules, limiters, 1, False, 64, 0)
        check(rules, limiters, 2, False, 0, 0)
        check(rules, limiters, 3, True, 32, 48)
        # Use the same schedule fields serialized by the production daemon.
        # Reload with new limiter state to exercise fixture restart.
        with TemporaryDirectory() as directory:
            path = Path(directory) / "schedule.json"
            path.write_text(json.dumps({"enabled": True, "rules": [asdict(rule) for rule in rules]}),
                            encoding="utf-8")
            restored = json.loads(path.read_text(encoding="utf-8"))
            rules = schedule.schedule_rules(restored["rules"])
        restarted = RateLimiter(), RateLimiter()
        check(rules, restarted, 3, True, 32, 48)
        check(rules, restarted, 3, False, 32, 48)
        self.assertEqual(tuple(limiter.statistics()[2] for limiter in restarted), (4096, 4096))
        def unavailable():
            raise OSError("clock unavailable")
        fallback = schedule.effective_policy(True, rules, unavailable, 32, 48, False)
        self.assertEqual((fallback.download, fallback.upload), (32, 48))


if __name__ == "__main__":
    unittest.main()
