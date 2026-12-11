#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Run the selected cumulative black-box E2E profile."""

import argparse
from fnmatch import fnmatchcase
import os
from pathlib import Path
import sys
import unittest

from client_adapters import CommandAdapter, RustleAdapter
from compat import command_prefix
from fixtures import DaemonTestCase
from profiles import PROFILES, select_cases
from test_catalog import CatalogTests, method_name


def select_workflows(profile):
    tier = "rustle" if profile == "all" else profile
    directory = str(Path(__file__).resolve().parent)
    tasks = []
    loader = unittest.TestLoader()
    for module in loader.discover(directory):
        for group in module:
            for case in group:
                if isinstance(case, DaemonTestCase):
                    method = getattr(case, case.id().rsplit(".", 1)[-1])
                    if PROFILES.index(method.minimum_version) <= PROFILES.index(tier):
                        tasks.append(case)
    if loader.errors:
        raise RuntimeError("\n".join(loader.errors))
    return tasks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", "--version", choices=(*PROFILES, "all"), default="all",
                        help="v2 only, v2+v3, or all (rustle)")
    parser.add_argument("--require-all", action="store_true", help="Fail if any selected test is skipped (default)")
    parser.add_argument("--list", action="store_true", help="List cases without starting clients")
    parser.add_argument("--case", action="append", metavar="PATTERN",
                        help="Select matching case names from this profile (repeatable shell-style patterns)")
    parser.add_argument("--timeout", type=float, default=60, help="Seconds per readiness or sync check")
    parser.add_argument("--quiet-time", type=float, default=5, help="Seconds for absence checks")
    parser.add_argument("--logs", type=Path, help="Save endpoint logs to a private directory")
    for role in ("target", "peer"):
        group = parser.add_mutually_exclusive_group()
        group.add_argument(f"--{role}")
        group.add_argument(f"--{role}-adapter")
    args = parser.parse_args()
    cases = select_cases(args.profile)
    external = args.target_adapter is not None or args.peer_adapter is not None
    workflows = [] if external else select_workflows(args.profile)
    if args.case:
        names = [case.name for case in cases] + [case.id().rsplit(".", 1)[-1] for case in workflows]
        for pattern in args.case:
            if not any(fnmatchcase(name, pattern) for name in names):
                parser.error(f"no cases match {pattern!r} in the selected profile")

        def matches(name):
            return any(fnmatchcase(name, pattern) for pattern in args.case)

        cases = tuple(case for case in cases if matches(case.name))
        workflows = [case for case in workflows if matches(case.id().rsplit(".", 1)[-1])]
    if args.list:
        print(*(case.name for case in cases), *(case.id().rsplit(".", 1)[-1] for case in workflows), sep="\n")
        return 0
    if not 0 < args.quiet_time <= args.timeout < float("inf"):
        parser.error("expected 0 < quiet-time <= timeout < infinity")

    specs = []
    for role in ("target", "peer"):
        builtin = getattr(args, role)
        external = getattr(args, role + "_adapter")
        if builtin is None and external is None:
            builtin = os.environ.get("RUSTLE_SYNC_E2E_COMMAND", "rustle-sync")
        if external is not None and any(case.kind == "contract" for case in cases):
            parser.error("The rustle profile requires built-in CLI endpoints for its local contracts")
        try:
            command = command_prefix(external if external is not None else builtin)
        except ValueError as error:
            parser.error(f"{role}: {error}")
        specs.append((role, CommandAdapter if external is not None else RustleAdapter, command))
    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)

    catalog = [CatalogTests(method_name(case), specs=specs, timeout=args.timeout,
                            quiet_time=args.quiet_time, logs=args.logs) for case in cases]
    for case in workflows:
        case.cli_command = specs[0][2]
        case.peer_cli_command = specs[1][2]
    suite = unittest.TestSuite([*catalog, *workflows])
    suite_size = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return int(not result.wasSuccessful() or bool(result.skipped) or result.testsRun != suite_size)


if __name__ == "__main__":
    sys.exit(main())
