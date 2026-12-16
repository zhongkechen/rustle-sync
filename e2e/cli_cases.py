# SPDX-License-Identifier: MPL-2.0

"""CLI fixtures for the shared E2E catalog."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

import contracts
from client_adapters import RustleAdapter
from compat import allocate_ports, connect_pair
from suites import SyncPair, build_suite


def build_cli_suite(cases, specs, *, timeout=60, quiet_time=5, logs=None):
    @contextmanager
    def open_pair(case):
        with TemporaryDirectory(prefix="sync-profile-") as work, ExitStack() as stack:
            ports = allocate_ports()
            endpoints = []
            for i, (role, adapter, command) in enumerate(specs):
                options = {"api_key": secrets.token_urlsafe(24)} if case.kind == "contract" else {}
                endpoint = adapter(command, role, Path(work) / role, *ports[2*i:2*i+2], **options)
                endpoints.append(endpoint)
                stack.callback(endpoint.stop)
            try:
                yield endpoints
            finally:
                if logs:
                    for endpoint in endpoints:
                        endpoint.stop()
                        if endpoint.log.exists():
                            path = logs / f"{case.name}-{endpoint.role}.log"
                            with open(path, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
                                out.write(endpoint.log.read_bytes())

    @contextmanager
    def open_sync(case):
        with open_pair(case) as (target, peer):
            rescan_reader = None
            if case.kind == "transport":
                target.start(timeout)
                peer.start(timeout)
                owner = peer.add(case.share_format)
                joined = target.add(case.share_format, owner["key"])
                # The target must dial the listening endpoint, not the reverse.
                target.connect(joined["id"], peer)
            else:
                joined_id = connect_pair(target, peer, case.role, case.share_format, case.mode, timeout)
                reader = target if case.role == "peer" else peer
                if case.mode == "read-only" and isinstance(reader, RustleAdapter):
                    def rescan_reader():
                        route = f"folders/{joined_id}"
                        if reader.http("GET", route)["iswritable"] is not False:
                            raise AssertionError("Reader is not registered read-only")
                        reader.http("POST", route + "/rescan")

            def restart(endpoint, while_stopped):
                endpoint.stop()
                while_stopped()
                endpoint.start(timeout)

            yield SyncPair(target, peer, while_offline=restart, rescan_reader=rescan_reader)

    @contextmanager
    def open_membership(case):
        with open_pair(case) as (target, peer):
            yield SyncPair(target, peer)

    def recovery_sources(case):
        from test_recovery import RecoverySources
        target, peer = (tuple(spec[2]) for spec in specs)
        return RecoverySources(target, peer, peer_primary=case.role == "primary")

    def run_contract(case):
        with open_pair(case) as (target, peer):
            getattr(contracts, case.name)(target, peer, timeout)

    return build_suite(cases, open_sync=open_sync, open_membership=open_membership,
                        recovery_sources=recovery_sources, run_contract=run_contract, timeout=timeout, quiet_time=quiet_time)
