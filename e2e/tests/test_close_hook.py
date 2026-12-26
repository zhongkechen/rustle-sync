# SPDX-License-Identifier: MPL-2.0

"""Unit tests for the optional adapter close() final-teardown hook."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import cli_cases
    from client_adapters import PeerProxy
    from fixtures import DaemonTestCase


class CloseHookTests(unittest.TestCase):
    def test_cli_suite_prefers_close_and_falls_back_to_stop(self):
        with_close = Mock(spec=["stop", "close"])
        without_close = Mock(spec=["stop"])
        specs = [
            ("target", SimpleNamespace(make=Mock(return_value=with_close))),
            ("peer", SimpleNamespace(make=Mock(return_value=without_close))),
        ]
        case = SimpleNamespace(name="sample", kind="contract")
        captured = {}

        def fake_contract(target, peer, timeout):
            captured["endpoints"] = [target, peer]

        with patch("cli_cases.allocate_ports", return_value=(40001, 40002, 40003, 40004)), \
                patch("cli_cases.contracts.sample", side_effect=fake_contract, create=True), \
                patch("cli_cases.build_suite") as build:
            cli_cases.build_cli_suite((case,), specs, timeout=10, quiet_time=1, logs=None)
            build.call_args.kwargs["run_contract"](case)
        self.assertEqual(captured["endpoints"], [with_close, without_close])
        with_close.close.assert_called_once_with()
        with_close.stop.assert_not_called()
        without_close.stop.assert_called_once_with()

    def test_daemon_testcase_stop_node_respects_close_and_logs(self):
        class Dummy(DaemonTestCase):
            def runTest(self):
                pass

        case = Dummy()
        with TemporaryDirectory() as tmp:
            node = Mock(spec=["stop", "close", "role", "log"])
            node.role = "peer"
            node.log = Path(tmp) / "peer.log"
            case.logs = None
            case.stop_node(node)
            node.close.assert_called_once_with()
            node.stop.assert_not_called()

            node.reset_mock()
            node.log.write_text("hi", encoding="utf-8")
            case.logs = Path(tmp) / "out"
            case.logs.mkdir()
            case.stop_node(node)
            node.stop.assert_called_once_with()
            node.close.assert_not_called()

            fallback = Mock(spec=["stop", "role", "log"])
            fallback.role = "target"
            fallback.log = Path(tmp) / "missing.log"
            case.logs = None
            case.stop_node(fallback)
            fallback.stop.assert_called_once_with()

    def test_peer_proxy_forwards_optional_close_hook(self):
        with_close = Mock(spec=["stop", "close"])
        proxy_with = PeerProxy(with_close, spec=None)
        getattr(proxy_with, "close", proxy_with.stop)()
        with_close.close.assert_called_once_with()
        with_close.stop.assert_not_called()

        without_close = Mock(spec=["stop"])
        proxy_without = PeerProxy(without_close, spec=None)
        getattr(proxy_without, "close", proxy_without.stop)()
        without_close.stop.assert_called_once_with()
