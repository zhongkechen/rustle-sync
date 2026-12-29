# SPDX-License-Identifier: MPL-2.0

"""Remote names and connection status from real, isolated share sessions."""

import json
import os
from pathlib import Path
import socket
import subprocess
import time

from browser_helpers import find_browser, requires_browser
from client_adapters import LOOPBACK
from disk_contract import encode
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for


class PeerRosterTests(DaemonTestCase):
    port_pairs = 5

    def roster(self, owner, fid):
        rows = owner.http("GET", f"folders/{fid}/peers")["peers"]
        result = {row["id"]: row for row in rows}
        self.assertEqual(len(rows), len(result), "Duplicate Peer ID")
        return result

    def standard_fixture(self):
        owner = self.start_node("roster-owner", max_parallel_peers=4)
        regular = owner.http("POST", "folders", {
            "name": "Peer roster fixture", "path": str(owner.share), "force": True, "version": 2,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        self.assertEqual(self.roster(owner, regular["id"]), {})
        other_path = owner.root / "separate"
        other_path.mkdir()
        separate = owner.http("POST", "folders", {
            "name": "Separate roster fixture", "path": str(other_path), "version": 2,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        others = []
        for role, name, share in (
            ("laptop", "Laptop", regular),
            ("second", "Laptop", regular),
            ("unnamed", "", regular),
            ("outside", "Outside", separate),
        ):
            peer = self.start_node(role, command=self.peer_command, device_name=name)
            fid = peer.add("ab", share["rosecret"])["id"]
            peer.connect(fid, owner)
            others.append((peer, peer.control("device_identity")["peerid"], fid))
        return owner, regular["id"], separate["id"], others

    @requires_version("v2", feature="management")
    def test_share_peer_roster_keeps_names_and_isolates_shares(self):
        owner, fid, separate, others = self.standard_fixture()
        (laptop, pid, _), (_, second, _), (_, unnamed, _), (_, outside, _) = others
        names = {pid: "Laptop", second: "Laptop", unnamed: None}

        def named_roster():
            rows = self.roster(owner, fid)
            return {key: row["name"] for key, row in rows.items()} == names and all(
                row["online"] for row in rows.values()
            )

        wait_for("authenticated names from three distinct peers", 25, named_roster)
        wait_for("unrelated peer only on its own share", 20,
                 lambda: set(self.roster(owner, separate)) == {outside})
        laptop.stop()
        wait_for("offline peer retains its name", 20, lambda: (
            (row := self.roster(owner, fid).get(pid)) is not None and row["name"] == "Laptop"
            and not row["online"]
        ))
        self.assertEqual(set(self.roster(owner, fid)), set(names))
        self.assertEqual(owner.http("GET", f"folders/{fid}/peers/{pid}")["name"], "Laptop")
        laptop.start(10)
        wait_for("same Peer ID becomes online again", 25, named_roster)

    @requires_version("v2", feature="management")
    def test_share_peer_roster_includes_discovered_peer_without_a_session(self):
        tracker_port, hub_port = next(self.ports)
        with self.start_hub(hub_port, "--tracker", f"{LOOPBACK}:{tracker_port}") as origin:
            owner = self.start_node("roster-target", sync_conf_url=origin + "/sync.conf",
                                    tracker_refresh_interval=0.5, tracker_protocols=["tcp"])
            # Public A/B protocol fixture: a read-only key with an all-zero body,
            # and its corresponding on-wire Tracker share ID. No generated key is read.
            fixture_read_key = "B" + "A" * 32
            fixture_tracker_share = bytes.fromhex("6768033e216468247bd031a0a2d9876d79818f8f")
            folder = owner.http("POST", "folders", {
                "path": str(owner.share), "secret": fixture_read_key,
                "searchlan": False, "searchdht": False, "usetracker": True, "relay": False,
            })
            fid = folder["id"]
            identity = b"discovery-fixture-id"
            self.assertEqual(len(identity), 20)
            with socket.socket() as unreachable, socket.create_connection((LOOPBACK, tracker_port), timeout=3) as tracker:
                # Hold the TCP port without listening, so the announcement cannot become a session.
                unreachable.bind((LOOPBACK, 0))
                port = unreachable.getsockname()[1]
                request = encode({
                    b"m": b"get_peers", b"peer": identity, b"share": fixture_tracker_share,
                    b"lp": port,
                })
                tracker.sendall(len(request).to_bytes(4, "big") + request)
                pid = identity.hex()
                wait_for("tracker candidate in peer roster without a session", 10,
                         lambda: self.roster(owner, fid).get(pid, {}).get("discovered") is True)
                row = owner.http("GET", f"folders/{fid}/peers/{pid}")
                self.assertIs(row["online"], False)
                self.assertIs(row["discovered"], True)
                self.assertIsNone(row["name"])
                self.assertIsNone(row["transport"])
                self.assertEqual(row["address"], f"{LOOPBACK}:{port}")
                owner.http("PATCH", f"folders/{fid}/prefs", {"usetracker": False})
                self.assertNotIn(pid, self.roster(owner, fid))

    @requires_version("v3", feature="advanced")
    def test_advanced_share_peer_roster_uses_authenticated_name(self):
        owner = self.start_node("advanced-roster", device_name="Owner")
        member = self.start_node("advanced-member", command=self.peer_command, device_name="Member")
        fid = owner.control("advanced_create")["id"]
        self.assertEqual(self.roster(owner, fid), {})
        invitation = owner.control("advanced_invite", id=fid)["invite"]
        member.control("advanced_join", invite=invitation,
                       peer_host=LOOPBACK, remote_port=owner.peer_port)
        wait_for("advanced join request", 20,
                 lambda: owner.control("advanced_pending", id=fid)["requests"])
        [request] = owner.control("advanced_pending", id=fid)["requests"]
        owner.control("advanced_set_member", id=fid, member=request["id"],
                      action="approve", role="read")
        pid = member.control("device_identity")["peerid"]
        wait_for("advanced member name", 20, lambda: (
            (row := self.roster(owner, fid).get(pid)) is not None
            and row["online"] and row["name"] == "Member"
        ))
        member.stop()
        wait_for("advanced member is offline but still known", 20,
                 lambda: not self.roster(owner, fid)[pid]["online"])
        self.assertEqual(self.roster(owner, fid)[pid]["name"], "Member")

    @requires_browser
    @requires_version("v2", feature="web")
    def test_headless_chromium_peer_roster_updates_without_reopening(self):
        owner, fid, _, others = self.standard_fixture()
        (peer, pid, _), (_, second, _), (_, unnamed, _), (_, outside, _) = others
        profile = self.root / "roster-browser"
        profile.mkdir()
        empty = owner.root / "empty-roster"
        empty.mkdir()
        owner.http("POST", "folders", {
            "name": "Empty roster fixture", "path": str(empty), "searchlan": False,
            "searchdht": False, "usetracker": False, "relay": False,
        })
        options = {
            "folder": "Peer roster fixture", "emptyFolder": "Empty roster fixture", "fid": fid, "peer": pid, "other": second,
            "unnamed": unnamed, "outside": outside, "signal": str(self.root / "roster-state"),
        }
        env = {**os.environ, "HOME": str(profile), "XDG_CONFIG_HOME": str(profile),
               "XDG_CACHE_HOME": str(profile), "RUSTLE_PEER_BROWSER_CASE": json.dumps(options)}
        # The driver has a 75s overall deadline and 15s per assertion.
        # After the restart it still has three independent polling stages;
        # 25s can prematurely kill a valid run before its own deadline.
        # Match the other browser workflows: 75s + 10s for process cleanup.
        browser_deadline = time.monotonic() + 85
        with subprocess.Popen(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             find_browser(), str(profile), f"http://{LOOPBACK}:{owner.http_port}/gui/"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        ) as browser:
            def stage(name):
                path = Path(options["signal"])
                if browser.poll() is not None:
                    _, error = browser.communicate()
                    self.fail(error or f"Browser exited before stage {name}")
                return path.exists() and path.read_text() == name
            try:
                wait_for("browser displayed peer roster", 25, lambda: stage("online"))
                peer.stop()
                wait_for("browser retained the offline row", 25, lambda: stage("offline"))
                peer.start(10)
                output, error = browser.communicate(timeout=max(0, browser_deadline - time.monotonic()))
                self.assertEqual(browser.returncode, 0, msg=output + error)
            finally:
                if browser.poll() is None:
                    browser.kill()
                    browser.communicate()
