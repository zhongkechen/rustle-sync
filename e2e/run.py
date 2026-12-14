#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Run E2E features against selected target and peer implementations."""

import argparse
import faulthandler
from contextlib import nullcontext
from fnmatch import fnmatchcase
from functools import partial
from importlib import import_module
import os
from pathlib import Path
import sys
import time
import unittest

from client_adapters import CommandAdapter, RustleAdapter
from compat import command_prefix
from fixtures import DaemonTestCase
from profiles import FEATURES, PROFILES, select_cases
from reporting import CaseReport, result_type
from suites import build_suite
from sync_scenarios import progress, test_start
from test_catalog import CatalogTests, method_name


def test_method(test):
    return getattr(test, test.id().rsplit(".", 1)[-1])


def select_workflows(profile):
    tier = "rustle" if profile == "all" else profile
    directory = str(Path(__file__).resolve().parent)
    tasks = []
    loader = unittest.TestLoader()
    for module in loader.discover(directory):
        for group in module:
            for case in group:
                if isinstance(case, DaemonTestCase):
                    method = test_method(case)
                    if method.feature not in FEATURES:
                        raise ValueError(f"Missing feature classification: {case.id()}")
                    if PROFILES.index(method.minimum_version) <= PROFILES.index(tier):
                        tasks.append(case)
    if loader.errors:
        raise RuntimeError("\n".join(loader.errors))
    return tasks


class VerboseResult(unittest.TextTestResult):
    """Flush a complete line before setup, and keep watching through cleanup."""

    def __init__(self, *args, trace_after=90, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace_after = trace_after

    def startTest(self, test):
        super().startTest(test)
        self.token = test_start.set(time.monotonic())
        progress(f"START {test.id()}")
        faulthandler.dump_traceback_later(self.trace_after, repeat=True)

    def stopTest(self, test):
        faulthandler.cancel_dump_traceback_later()
        self.stream.writeln()
        try:
            progress(f"END {test.id()}")
        finally:
            test_start.reset(self.token)
            super().stopTest(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", "--version", choices=(*PROFILES, "all"), default="all",
                        help="v2 only, v2+v3, or all (rustle)")
    parser.add_argument("--feature", choices=FEATURES, action="append", help="Select features (repeatable)")
    parser.add_argument("--creators", choices=("both", "target", "peer"), default="both",
                        help="Select the share creator for standard sync only")
    parser.add_argument("--fixture-module", help="Import an explicitly selected external pair fixture module")
    parser.add_argument("--portable", action="store_true",
                        help="Select only the shared sync and membership scenarios")
    parser.add_argument("--require-all", action="store_true", help="Fail if any selected test is skipped (default)")
    parser.add_argument("--list", action="store_true", help="List cases without starting clients")
    parser.add_argument("--case", action="append", metavar="PATTERN",
                        help="Select matching case names (repeatable shell-style patterns)")
    parser.add_argument("--timeout", type=float, default=60, help="Seconds per readiness or sync check")
    parser.add_argument("--trace-after", type=float, metavar="SECONDS",
                        help="Log each case start and dump stacks while it runs longer than this duration")
    parser.add_argument("--quiet-time", type=float, default=5, help="Seconds for absence checks")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Trace cases, nodes and waits; dump Python stacks every 90s per case")
    parser.add_argument("--logs", type=Path, help="Save built-in endpoint logs to a private directory")
    parser.add_argument("--report-json", type=Path, metavar="FILE",
                        help="Write selected cases and observed outcomes (no endpoint logs)")
    for role in ("target", "peer"):
        group = parser.add_mutually_exclusive_group()
        group.add_argument(f"--{role}")
        group.add_argument(f"--{role}-adapter")
    args = parser.parse_args(argv)
    if not 0 < args.quiet_time <= args.timeout < float("inf"):
        parser.error("expected 0 < quiet-time <= timeout < infinity")
    if args.trace_after is not None and not 0 < args.trace_after < float("inf"):
        parser.error("expected 0 < trace-after < infinity")
    if args.fixture_module and any((args.target, args.peer, args.target_adapter, args.peer_adapter, args.logs)):
        parser.error("An external fixture configures its own endpoints and logging")
    fixture = import_module(args.fixture_module) if args.fixture_module else None
    external = args.target_adapter is not None or args.peer_adapter is not None
    creators = ("target", "peer") if args.creators == "both" else (args.creators,)
    cases = select_cases(args.profile, creators=creators)
    if fixture is not None or args.portable:
        cases = tuple(case for case in cases if case.kind != "contract")
    # External command adapters have no target management HTTP interface.
    if args.target_adapter is not None or args.portable:
        cases = tuple(case for case in cases if case.kind != "transport")
    workflows = [] if fixture is not None or external or args.portable else select_workflows(args.profile)
    extensions = []
    if fixture is not None and not args.portable and hasattr(fixture, "extra_cases"):
        extensions = list(fixture.extra_cases(args.profile))
    # Extensions contribute only explicit feature-tagged TestCases; they do not
    # get to redefine or replace public catalog scenarios.
    entries = [(case.feature, case.name, "catalog", case) for case in cases]
    entries.extend((test_method(case).feature, case.id().rsplit(".", 1)[-1], "workflow", case)
                   for case in workflows)
    entries.extend((feature, case.id().rsplit(".", 1)[-1], "extension", case)
                   for feature, case in extensions)
    if any(feature not in FEATURES for feature, _, _, _ in entries):
        parser.error("A fixture contains an unknown feature")
    names = [name for _, name, _, _ in entries]
    if len(set(names)) != len(names):
        parser.error("Duplicate test case names in the selected profile and fixture")
    if args.feature:
        entries = [item for item in entries if item[0] in args.feature]
        for feature in args.feature:
            if not any(item[0] == feature for item in entries):
                parser.error(f"no cases for feature {feature!r} in the selected profile and fixture")
    if args.case:
        for pattern in args.case:
            if not any(fnmatchcase(name, pattern) for _, name, _, _ in entries):
                parser.error(f"no cases match {pattern!r} in the selected profile and features")
        entries = [item for item in entries if any(fnmatchcase(item[1], p) for p in args.case)]
    if not entries:
        parser.error("no cases selected")
    entries.sort(key=lambda item: (FEATURES.index(item[0]), item[1]))
    if args.list and args.report_json:
        parser.error("--report-json requires executing the selected cases")
    if args.list:
        print(*(name for _, name, _, _ in entries), sep="\n")
        return 0

    specs = []
    if fixture is None:
        for role in ("target", "peer"):
            adapter = getattr(args, role + "_adapter")
            builtin = getattr(args, role) or os.environ.get("RUSTLE_SYNC_E2E_COMMAND", "rustle-sync")
            if adapter is not None and any(kind == "catalog" and case.kind == "contract"
                                           for _, _, kind, case in entries):
                parser.error("Local contracts require built-in CLI endpoints; select --portable")
            try:
                command = command_prefix(adapter if adapter is not None else builtin)
            except ValueError as error:
                parser.error(f"{role}: {error}")
            specs.append((role, CommandAdapter if adapter is not None else RustleAdapter, command))
    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)

    selected = unittest.TestSuite()
    report = CaseReport(args.profile) if args.report_json else None
    for feature, name, kind, case in entries:
        if kind == "catalog":
            if fixture is None:
                tests = (CatalogTests(method_name(case), specs=specs, timeout=args.timeout,
                                      quiet_time=args.quiet_time, logs=args.logs),)
            else:
                tests = build_suite((case,), open_sync=getattr(fixture, "open_sync", None),
                                    open_membership=getattr(fixture, "open_membership", None),
                                    timeout=args.timeout, quiet_time=args.quiet_time)
        else:
            if kind == "workflow":
                case.cli_command = specs[0][2]
                case.peer_cli_command = specs[1][2]
            tests = (case,)
        for test in tests:
            selected.addTest(test)
            if report is not None:
                report.add(test, feature, name, kind, case)

    size = selected.countTestCases()
    tracing = args.verbose or args.trace_after is not None
    cls = VerboseResult if tracing else unittest.TextTestResult
    if report is not None:
        cls = result_type(cls, report)
    if tracing:
        cls = partial(cls, trace_after=args.trace_after or 90)
    try:
        context = fixture.environment() if fixture and hasattr(fixture, "environment") else nullcontext()
        with context:
            runner = unittest.TextTestRunner(verbosity=1 if args.verbose else 2, resultclass=cls)
            result = runner.run(selected)
    finally:
        if report is not None:
            report.write(args.report_json)
    return int(not result.wasSuccessful() or bool(result.skipped) or result.testsRun != size or
               (report is not None and not report.require_pass()))


if __name__ == "__main__":
    sys.exit(main())
