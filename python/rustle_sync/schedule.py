# SPDX-License-Identifier: MPL-2.0

"""Validate the management API's weekly transfer rules."""

from dataclasses import dataclass


def rate(value):
    if isinstance(value, str) and (value == "-1" or value.isascii() and value.isdecimal()):
        value = int(value)
    if type(value) is not int or not -1 <= value < 2**31:
        raise ValueError("Expected a rate of -1 or a nonnegative integer in KiB/s")
    return value


@dataclass(frozen=True)
class ScheduleRule:
    day: int
    start: int
    end: int
    down_limit: int
    up_limit: int

    def __post_init__(self):
        fields = (self.day, self.start, self.end, self.down_limit, self.up_limit)
        if any(type(value) is not int for value in fields):
            raise ValueError("Schedule rule fields must be integers")
        if not (0 <= self.day < 7 and 0 <= self.start < self.end <= 24):
            raise ValueError("Expected day 0–6 and a nonempty hour range within 0–24")
        rate(self.down_limit)
        rate(self.up_limit)


def schedule_rules(values):
    if not isinstance(values, list) or len(values) > 7 * 24:
        raise ValueError("Expected at most 168 weekly schedule rules")
    rules = tuple(ScheduleRule(**fields) for fields in values)
    end_by_day = [0] * 7
    for rule in sorted(rules, key=lambda rule: (rule.day, rule.start)):
        if rule.start < end_by_day[rule.day]:
            raise ValueError("Schedule rules on the same day cannot overlap")
        end_by_day[rule.day] = rule.end
    return rules
