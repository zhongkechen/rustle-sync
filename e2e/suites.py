# SPDX-License-Identifier: MPL-2.0

"""Run selected catalog cases with caller-supplied endpoint adapters."""

from dataclasses import dataclass
from typing import Callable
import unittest

from advanced import run_advanced
from sync_scenarios import Endpoint, run_read_only, run_read_write


@dataclass
class SyncPair:
    target: Endpoint
    peer: Endpoint
    report_initial: Callable[[bool], None] | None = None
    while_offline: Callable[[Endpoint, Callable[[], None]], None] | None = None

    def endpoints(self):
        if (self.target.role, self.peer.role) != ("target", "peer"):
            raise ValueError("Endpoint roles must be target and peer")
        return self.target, self.peer


def build_suite(cases, *, open_sync=None, open_membership=None, run_contract=None,
                timeout=45, quiet_time=8):
    """Build one suite from a profile selection; missing adapters are errors."""
    handlers = {"sync": open_sync, "membership": open_membership, "contract": run_contract}

    def bind(case):
        if handlers.get(case.kind) is None:
            raise ValueError(f"No {case.kind} adapter configured for {case.name}")

        def check():
            if case.kind == "contract":
                run_contract(case)
            elif case.kind == "membership":
                with open_membership(case) as pair:
                    target, peer = pair.endpoints()
                    owner, member = (target, peer) if case.role == "target" else (peer, target)
                    run_advanced(owner, member, timeout=timeout, quiet_time=quiet_time)
            else:
                with open_sync(case) as pair:
                    target, peer = pair.endpoints()
                    options = dict(timeout=timeout, report_initial=pair.report_initial)
                    if case.mode == "read-write":
                        run_read_write(target, peer, creator=case.role,
                                       while_offline=pair.while_offline, **options)
                    else:
                        reader = "target" if case.role == "peer" else "peer"
                        run_read_only(target, peer, reader=reader, **options)

        return unittest.FunctionTestCase(check, description=f"[{case.tier}] {case.name}")

    return unittest.TestSuite(bind(case) for case in cases)
