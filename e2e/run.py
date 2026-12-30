#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Run E2E features against selected target and peer implementations."""

import argparse
from contextlib import ExitStack
from copy import deepcopy
import faulthandler
from fnmatch import fnmatchcase
from importlib import import_module
from itertools import zip_longest
import multiprocessing
from multiprocessing.connection import wait
from pathlib import Path
import sys
import time
import unittest

import client_adapters
from client_adapters import AdapterSpec, PeerAdapter, PeerSpec, TargetAdapter
from fixtures import DaemonTestCase
from profiles import FEATURES, PROFILES, select_cases
from reporting import CaseReport, result_type
from sync_scenarios import progress, test_start
from test_catalog import CatalogTests, method_name
from wait_policy import wait_overrides


def test_method(test):
    return getattr(test, test.id().rsplit(".", 1)[-1])


def select_workflows(profile, *, deployment=False):
    tier = "rustle" if profile == "all" else profile
    directory = str(Path(__file__).resolve().parent)
    tasks = []
    loader = unittest.TestLoader()
    discovered = loader.discover(directory)
    if loader.errors:
        raise RuntimeError("\n".join(loader.errors))
    for module in discovered:
        for group in module:
            for case in group:
                if isinstance(case, DaemonTestCase):
                    method = test_method(case)
                    if method.feature not in FEATURES:
                        raise ValueError(f"Missing feature classification: {case.id()}")
                    if getattr(method, "deployment_check", False) != deployment:
                        continue
                    if PROFILES.index(method.minimum_version) <= PROFILES.index(tier):
                        tasks.append(case)
    return tasks


class VerboseResult(unittest.TextTestResult):
    """Flush a complete line before setup, and keep watching through cleanup."""

    def startTest(self, test):
        super().startTest(test)
        self.token = test_start.set(time.monotonic())
        progress(f"START {test.id()}")
        faulthandler.dump_traceback_later(90, repeat=True)

    def stopTest(self, test):
        faulthandler.cancel_dump_traceback_later()
        self.stream.writeln()
        try:
            progress(f"END {test.id()}")
        finally:
            test_start.reset(self.token)
            super().stopTest(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", choices=(*PROFILES, "all"), default="all",
                        help="v2 only, v2+v3, or all (rustle)")
    parser.add_argument("--feature", choices=FEATURES, action="append", help="Select features (repeatable)")
    parser.add_argument("--jobs", type=int, default=1, metavar="N",
                        help="Run up to N cases in separate processes (default: 1, serial)")
    parser.add_argument("--deployment-checks", action="store_true",
                        help="Select stopped-volume deployment checks instead of the ordinary wire suite")
    parser.add_argument("--alternate-target-command", metavar="PATH",
                        help="Second implementation executable for a stopped-volume round trip")
    parser.add_argument("--list", action="store_true", help="List cases without starting clients")
    parser.add_argument("--case", action="append", metavar="PATTERN",
                        help="Select matching case names (repeatable shell-style patterns)")
    parser.add_argument("--timeout", type=float,
                        help="Seconds per catalog wait; minimum for workflow readiness and sync waits")
    parser.add_argument("--quiet-time", type=float,
                        help="Override seconds for absence checks")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Trace cases, nodes and waits; dump Python stacks every 90s per case")
    parser.add_argument("--logs", type=Path, help="Save endpoint logs to a private directory")
    parser.add_argument("--report-json", type=Path, metavar="FILE",
                        help="Write selected cases and observed outcomes (no endpoint logs)")
    for role in ("target", "peer"):
        parser.add_argument(f"--{role}-adapter", metavar="MODULE:CLASS",
                            help=f"Explicit {role} adapter class; required to run tests")
        parser.add_argument(f"--{role}-command", metavar="PATH",
                            help=f"Executable path for the {role} adapter, if needed")
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if sys.flags.optimize and not args.list:
        parser.error("E2E execution requires Python assertions; remove -O and unset PYTHONOPTIMIZE")
    timeout = 60 if args.timeout is None else args.timeout
    quiet_time = 5 if args.quiet_time is None else args.quiet_time
    if not 0 < quiet_time <= timeout < float("inf"):
        parser.error("expected 0 < quiet-time <= timeout < infinity")
    if args.alternate_target_command and not args.deployment_checks:
        parser.error("--alternate-target-command requires --deployment-checks")
    cases = () if args.deployment_checks else select_cases(args.profile)
    workflows = (select_workflows(args.profile, deployment=True) if args.deployment_checks
                 else select_workflows(args.profile))
    entries = [(case.feature, case.name, "catalog", case) for case in cases]
    entries.extend((test_method(case).feature, case.id().rsplit(".", 1)[-1], "workflow", case)
                   for case in workflows)
    names = [name for _, name, _, _ in entries]
    if len(set(names)) != len(names):
        parser.error("Duplicate test case names in the selected profile")
    if args.feature:
        entries = [item for item in entries if item[0] in args.feature]
        for feature in args.feature:
            if not any(item[0] == feature for item in entries):
                parser.error(f"no cases for feature {feature!r} in the selected profile")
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

    fixture_peers = {
        name: getattr(test_method(case), "peer_fixture", None)
        for _, name, kind, case in entries if kind == "workflow"
    }
    needs_peer = any(not fixture_peers.get(name) for _, name, _, _ in entries)
    specs = []
    for role in ("target", "peer"):
        adapter = getattr(args, role + "_adapter")
        if adapter is None:
            parser.error(f"--{role}-adapter is required to run tests")
        try:
            module, sep, name = adapter.partition(":")
            if not sep or not module or not name.isidentifier():
                raise ValueError("adapter must be MODULE:CLASS")
            adapter_class = getattr(import_module(module), name)
            interface = TargetAdapter if role == "target" else PeerAdapter
            if not isinstance(adapter_class, type) or not issubclass(adapter_class, interface):
                raise ValueError(f"class must implement {interface.__name__}")
            command = getattr(args, role + "_command")
            if command is not None and (not command or "\0" in command):
                raise ValueError("command must be a nonempty executable path")
            options = {"command": [str(Path(command).absolute())]} if command is not None else {}
        except (ImportError, AttributeError, ValueError) as error:
            parser.error(f"{role}: {error}")
        factory = AdapterSpec if role == "target" else PeerSpec
        specs.append((role, factory(adapter_class, options)))
    if args.deployment_checks:
        if not args.alternate_target_command or not args.target_command:
            parser.error("deployment checks require two explicit target executables")
        initial = Path(args.target_command).resolve()
        alternate = Path(args.alternate_target_command).resolve()
        if not initial.is_file() or not alternate.is_file():
            parser.error("deployment target commands must identify existing executable files")
        if initial.samefile(alternate):
            parser.error("deployment checks require distinct target executables")
        specs.append(("alternate_target", AdapterSpec(specs[0][1].adapter,
                                                       {"command": [str(alternate)]})))
    args.jobs = min(args.jobs, len(entries))
    if args.jobs > 1 and any(spec.adapter.required_lan_port is not None for role, spec in specs
                             if role == "target" or needs_peer):
        parser.error("adapters requiring a fixed LAN port must run with --jobs 1")
    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)

    selected = unittest.TestSuite()
    report = CaseReport(args.profile) if args.report_json or args.jobs > 1 else None
    for feature, name, kind, case in entries:
        if kind == "catalog":
            test = CatalogTests(method_name(case), specs=specs, timeout=timeout,
                                quiet_time=quiet_time, logs=args.logs)
        else:
            test = case
            test.cli_command = specs[0][1]
            test.peer_cli_command = None if fixture_peers[name] else specs[1][1]
            test.logs = args.logs
            if args.deployment_checks:
                test.alternate_target_command = specs[2][1]
        selected.addTest(test)
        if report is not None:
            report.add(test, feature, name, kind, case, peer_fixture=fixture_peers.get(name))
            if args.deployment_checks:
                report.cases[id(test)]["scope"] = (
                    "Stopped-volume target → alternate target → target; independent peer stays online"
                )

    try:
        if args.jobs > 1:
            return run_parallel(args, specs, needs_peer, selected, report)
        status, count = run_suite(args, specs, needs_peer, selected, report)
        return int(status or count != len(entries) or (report is not None and not report.require_pass()))
    finally:
        if args.report_json:
            report.write(args.report_json)


def run_suite(args, specs, needs_peer, selected, report):
    cls = VerboseResult if args.verbose else unittest.TextTestResult
    if report is not None:
        cls = result_type(cls, report)
    # In parallel the parent prints complete result lines as cases finish.
    verbosity = 1 if args.verbose else (0 if args.jobs > 1 else 2)
    runner = unittest.TextTestRunner(verbosity=verbosity, resultclass=cls)
    with wait_overrides(timeout=args.timeout, quiet_time=args.quiet_time), ExitStack() as suite:
        entered = []
        for role, spec in specs:
            if role == "peer" and not needs_peer:
                continue
            key = (spec.adapter, spec.options)
            if key not in entered:
                suite.enter_context(spec.adapter.suite_context(deepcopy(spec.options)))
                entered.append(key)
        result = runner.run(selected)
    return int(not result.wasSuccessful() or bool(result.skipped)), result.testsRun


def worker(pipe, args, specs, needs_peer, ports):
    client_adapters.worker_ports = ports
    report = CaseReport(args.profile)
    assigned = 0

    def run_cases(result):
        nonlocal assigned
        # Let unittest handle setup, subtests, cleanup and traceback formatting.
        # Acknowledge the case before running it, then send its public row.
        while (item := pipe.recv()) is not None:
            test, row = item
            assigned += 1
            report.cases[id(test)] = row
            pipe.send(None)
            unittest.TestSuite([test])(result)
            pipe.send(report.cases.pop(id(test)))

    with pipe:
        status, count = run_suite(args, specs, needs_peer, run_cases, report)
    check_imports()
    sys.exit(int(status or assigned != count))


def run_parallel(args, specs, needs_peer, selected, report):
    # Use fresh interpreters on both platforms. Keep one case in flight per
    # worker so slow cases do not hold up a preassigned batch.
    ctx = multiprocessing.get_context("spawn")
    ports = ctx.Array("b", 65536)
    started = time.monotonic()
    # Spread adjacent browser and bulk I/O cases across the run without
    # changing selection or the report order.
    groups = {}
    for test in selected:
        groups.setdefault(report.cases[id(test)]["feature"], []).append(test)
    pending = (test for batch in zip_longest(*groups.values()) for test in batch if test is not None)
    active = {}
    processes = []

    def dispatch(pipe):
        test = next(pending, None)
        if test is None:
            pipe.send(None)
            pipe.close()
            return
        active[pipe] = test
        pipe.send((test, report.cases[id(test)]))

    try:
        for index in range(args.jobs):
            parent, child = ctx.Pipe()
            process = ctx.Process(target=worker, name=f"e2e-{index + 1}",
                                  args=(child, args, specs, needs_peer, ports))
            process.start()
            child.close()
            processes.append(process)
            dispatch(parent)
        while active:
            for pipe in wait(active):
                test = active[pipe]
                try:
                    row = pipe.recv()
                except (EOFError, ConnectionError):
                    print(f"Worker exited before reporting {test.id()}", file=sys.stderr)
                    if report.cases[id(test)]["result"] == "started":
                        report.set_result(test, "error")
                    del active[pipe]
                    pipe.close()
                    continue
                if row is None:
                    report.set_result(test, "started")
                    continue
                del active[pipe]
                report.cases[id(test)] = row
                if not args.verbose:
                    print(f"{test.id()} ... {row['result']}", file=sys.stderr)
                dispatch(pipe)
    except BaseException:
        for process in processes:
            process.terminate()
        raise
    finally:
        for pipe in active:
            pipe.close()
        for process in processes:
            process.join()

    failed = any(p.exitcode != 0 for p in processes) or not report.require_pass()
    passed = sum(row["result"] == "passed" for row in report.cases.values())
    print(f"{passed}/{len(report.cases)} passed with {len(processes)} workers "
          f"in {time.monotonic() - started:.3f}s ({'FAILED' if failed else 'OK'})", file=sys.stderr)
    return int(failed)


def check_imports():
    if "rustle_sync" in sys.modules:
        raise RuntimeError("The black-box runner imported the implementation into its own process")


if __name__ == "__main__":
    result = main()
    check_imports()
    sys.exit(result)
