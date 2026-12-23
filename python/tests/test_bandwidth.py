# SPDX-License-Identifier: MPL-2.0

import unittest
from unittest.mock import patch

from rustle_sync.bandwidth import RateLimiter, SPEED_BUCKET_NS


class TransferSpeedTests(unittest.TestCase):
    def test_content_rates_are_bounded_non_destructive_and_expire(self):
        rate = RateLimiter()
        rate.set_limit(512)
        with patch("rustle_sync.bandwidth.time.monotonic_ns", return_value=0) as clock:
            self.assertEqual(rate.speed(), 0)
            rate.record(300)
            rate.record(700)
            self.assertEqual(rate.speed(), 1000)
            self.assertEqual(rate.speed(), 1000)
            clock.return_value = SPEED_BUCKET_NS
            rate.record(500)
            self.assertEqual(rate.speed(), 1500)
            clock.return_value = 4 * SPEED_BUCKET_NS
            self.assertEqual(rate.speed(), 500)
            clock.return_value = 5 * SPEED_BUCKET_NS
            self.assertEqual(rate.speed(), 0)
            for bucket in range(6, 106):
                clock.return_value = bucket * SPEED_BUCKET_NS
                rate.record(10)
            self.assertEqual(rate.speed(), 40)
            self.assertLessEqual(len(rate._speed), 4)

    def test_session_totals_and_peak_reset_without_resetting_live_speed(self):
        rate = RateLimiter()
        with patch("rustle_sync.bandwidth.time.monotonic_ns", return_value=0) as clock:
            rate.record(100)
            clock.return_value = SPEED_BUCKET_NS
            rate.record(200)
            self.assertEqual(rate.statistics(), (300, 300, 300))
            self.assertEqual(rate.statistics(reset=True), (0, 0, 300))
            self.assertEqual(rate.speed(), 300)
            rate.record(50)
            self.assertEqual(rate.statistics(), (50, 50, 350))
            self.assertEqual(rate.speed(), 350)
            clock.return_value = 5 * SPEED_BUCKET_NS
            self.assertEqual(rate.speed(), 0)
            self.assertEqual(rate.statistics(), (50, 50, 350))
