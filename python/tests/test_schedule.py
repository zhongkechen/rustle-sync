# SPDX-License-Identifier: MPL-2.0

"""Shared local-clock and weekly rule selection fixtures."""

from datetime import datetime, timedelta, timezone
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


if __name__ == "__main__":
    unittest.main()
