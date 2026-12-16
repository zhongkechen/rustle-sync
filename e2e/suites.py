# SPDX-License-Identifier: MPL-2.0

"""Run selected catalog cases with caller-supplied endpoint adapters."""

from dataclasses import dataclass
from typing import Callable
import unittest

from advanced import run_advanced, run_advanced_denial
from direct_transport import check_direct_tcp
from file_metadata import run_file_mtime
from sync_scenarios import Endpoint, run_read_only, run_read_write


@dataclass
class SyncPair:
    target: Endpoint
    peer: Endpoint
    report_initial: Callable[[bool], None] | None = None
    while_offline: Callable[[Endpoint, Callable[[], None]], None] | None = None

    rescan_reader: Callable[[], None] | None = None

    def endpoints(self):
        if (self.target.role, self.peer.role) != ("target", "peer"):
            raise ValueError("Endpoint roles must be target and peer")
        return self.target, self.peer


def build_suite(cases, *, open_sync=None, open_membership=None, recovery_sources=None, run_contract=None,
                timeout=45, quiet_time=8):
    """Build one suite from a profile selection; missing adapters are errors."""
    handlers = {"sync": open_sync, "transport": open_sync, "membership": open_membership,
                "recovery": recovery_sources, "contract": run_contract}

    def bind(case):
        if handlers.get(case.kind) is None:
            raise ValueError(f"No {case.kind} adapter configured for {case.name}")

        def check():
            if case.kind == "contract":
                run_contract(case)
            elif case.kind == "recovery":
                from test_recovery import run_recovery
                run_recovery(recovery_sources(case))
            elif case.kind == "membership":
                with open_membership(case) as pair:
                    target, peer = pair.endpoints()
                    owner, member = (target, peer) if case.role == "target" else (peer, target)
                    scenario = run_advanced_denial if case.mode == "deny" else run_advanced
                    scenario(owner, member, timeout=timeout, quiet_time=quiet_time)
            elif case.kind == "transport":
                with open_sync(case) as pair:
                    check_direct_tcp(*pair.endpoints(), timeout=timeout)
            else:
                with open_sync(case) as pair:
                    target, peer = pair.endpoints()
                    options = dict(timeout=timeout, report_initial=pair.report_initial)
                    if case.behavior == "file-mtime":
                        receiver, writer = (target, peer) if case.role == "peer" else (peer, target)
                        run_file_mtime(receiver, writer, **options)
                    elif case.mode == "read-write":
                        run_read_write(target, peer, creator=case.role,
                                       while_offline=pair.while_offline, **options)
                    else:
                        reader = "target" if case.role == "peer" else "peer"
                        run_read_only(target, peer, reader=reader, quiet_time=quiet_time,
                                      rescan_reader=pair.rescan_reader, **options)

        return unittest.FunctionTestCase(check, description=f"[{case.tier}] {case.name}")

    return unittest.TestSuite(bind(case) for case in cases)
