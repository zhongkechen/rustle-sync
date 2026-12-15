# SPDX-License-Identifier: MPL-2.0

import unittest
from threading import Event

from rustle_sync.codec import decode, encode
from rustle_sync.hub_io import ConnectionBudget, records
from rustle_sync.relay import RELAY_ROUTE_TTL, _RouteBook
from rustle_sync.tracker import _normalize_local_addresses, _tracker_datagram, UDP_TRACKER_PREFIX


class HubBookkeepingTests(unittest.TestCase):
    def test_connection_budget_reuses_released_capacity(self):
        budget = ConnectionBudget(2, 1)
        self.assertTrue(budget.acquire("127.0.0.1"))
        self.assertTrue(budget.acquire("::1"))
        budget.release("127.0.0.1")
        self.assertTrue(budget.acquire("::ffff:127.0.0.1"))
        budget.release("127.0.0.1")
        budget.release("::1")

    def test_route_book_releases_expired_and_closed_entries(self):
        left, right = bytes(20), bytes([1]) * 20
        route = left, right, 7
        routes = _RouteBook()
        self.assertTrue(routes.add(route, left, 0))
        self.assertEqual(routes.expired(0), [])
        self.assertEqual(routes.expired(RELAY_ROUTE_TTL), [route])
        self.assertTrue(routes.remove(route))
        self.assertEqual(routes.counts, {})
        self.assertTrue(routes.add(route, left, RELAY_ROUTE_TTL))
        self.assertTrue(routes.accept(route, left, RELAY_ROUTE_TTL))
        self.assertEqual(routes.expired(RELAY_ROUTE_TTL * 2), [])
        self.assertTrue(routes.remove(route))
        self.assertEqual(routes.counts, {})

    def test_fragmented_normal_records_preserve_order(self):
        class Fragments:
            def __init__(self):
                self.parts = iter((b"\x04p", None, b"on", None, b"g\x02ok", b""))

            def recv(self, _):
                part = next(self.parts)
                if part is None:
                    raise TimeoutError()
                return part

        output = type("Status", (), {"closed": Event()})()
        self.assertEqual(list(records(Fragments(), Event(), output, 1, lambda b: b[0] + 1)),
                         [b"\x04pong", b"\x02ok"])

    def test_normal_compact_addresses_and_datagram_size(self):
        compact = b"\x7f\x00\x00\x01\x10\xe1"
        self.assertEqual(_normalize_local_addresses({b"la": compact, b"la_list": encode([compact])}),
                         (compact, encode([compact])))
        peers = [{b"p": bytes([i]) * 20} for i in range(1, 9)]
        packet = _tracker_datagram({b"m": b"peers", b"peers": peers}, 90)
        self.assertLessEqual(len(packet), 90)
        result = decode(packet[len(UDP_TRACKER_PREFIX):])
        self.assertEqual(result[b"peers"], peers[:2])
