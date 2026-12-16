# SPDX-License-Identifier: MPL-2.0

"""Resource policy contracts tested without network traffic."""

from threading import Event
import unittest
from unittest.mock import Mock

from rustle_sync.dht import RoutingTable
from rustle_sync.udp_limits import ResponseBudget
from rustle_sync.utp import CS_CONNECTED, UTP_RECV_WINDOW, _UtpConn


class DatagramPolicyTests(unittest.TestCase):
    def test_source_and_listener_budgets_renew_together(self):
        now = [1.0]
        budget = ResponseBudget(per_ip=2, total=3, clock=lambda: now[0])
        self.assertTrue(budget.allow("127.0.0.1"))
        self.assertTrue(budget.allow("127.0.0.1"))
        self.assertFalse(budget.allow("127.0.0.1"))
        self.assertTrue(budget.allow("127.0.0.2"))
        self.assertFalse(budget.allow("127.0.0.3"))
        now[0] += 1
        self.assertTrue(budget.allow("127.0.0.1"))

    def test_receive_window_accounts_for_both_queues(self):
        connection = _UtpConn(("127.0.0.1", 9000), 1, 2, Mock(), CS_CONNECTED, 5, 0, Event())
        connection.to_app.extend(b"local fixture")
        connection.ooo_bytes = 16
        self.assertEqual(connection.recv_window(), UTP_RECV_WINDOW - len(b"local fixture") - 16)

    def test_unverified_route_hints_are_not_advertised_or_persisted(self):
        routing = RoutingTable(bytes(20))
        node_id = b"\x80" + bytes(19)
        routing.add_node(node_id, "127.0.0.1", 9000, seen=False)
        self.assertEqual(routing.export_nodes(), [])
        self.assertEqual(routing.closest_nodes(node_id, verified_only=True), [])
        routing.add_node(node_id, "127.0.0.1", 9000, seen=True)
        self.assertFalse(routing.add_node(node_id, "127.0.0.2", 9000, seen=False))
        self.assertEqual(routing.closest_nodes(node_id, verified_only=True)[0].address, ("127.0.0.1", 9000))
