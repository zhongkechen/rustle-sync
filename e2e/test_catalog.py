# SPDX-License-Identifier: MPL-2.0

"""Expose every endpoint catalog case as a named unittest test."""

import unittest

from cli_cases import build_cli_suite
from client_adapters import RustleAdapter
from fixtures import default_command
from profiles import CATALOG, requires_version


def method_name(case):
    return "test_" + case.name.replace("-", "_")


class CatalogTests(unittest.TestCase):
    def __init__(self, methodName="runTest", *, specs=None, timeout=60, quiet_time=5, logs=None):
        super().__init__(methodName)
        self.specs = specs
        self.timeout = timeout
        self.quiet_time = quiet_time
        self.logs = logs


def make_test(case):
    @requires_version(case.tier, feature=case.feature)
    def check(self):
        specs = self.specs
        if specs is None:
            command = default_command()
            specs = [(role, RustleAdapter, command) for role in ("target", "peer")]
        # Run the same assertions as the adapter harness and let TestCase report failures.
        build_cli_suite((case,), specs, timeout=self.timeout, quiet_time=self.quiet_time,
                        logs=self.logs).debug()

    check.__name__ = method_name(case)
    return check


for case in CATALOG:
    check = make_test(case)
    setattr(CatalogTests, check.__name__, check)
