# SPDX-License-Identifier: MPL-2.0

"""Remote names and connection status from real, isolated share sessions."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

from client_adapters import LOOPBACK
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
            "name": "Peer roster fixture", "path": str(owner.share), "force": True,
            "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
        })
        self.assertEqual(self.roster(owner, regular["id"]), {})
        other_path = owner.root / "separate"
        other_path.mkdir()
        separate = owner.http("POST", "folders", {
            "name": "Separate roster fixture", "path": str(other_path),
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
            others.append((peer, peer.http("GET", "client")["peerid"], fid))
        return owner, regular["id"], separate["id"], others

    @requires_version("rustle", feature="management")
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

    @requires_version("rustle", feature="advanced")
    def test_advanced_share_peer_roster_uses_authenticated_name(self):
        owner = self.start_node("advanced-roster", device_name="Owner")
        member = self.start_node("advanced-member", command=self.peer_command, device_name="Member")
        fid = owner.control("advanced_create")["id"]
        self.assertEqual(self.roster(owner, fid), {})
        invitation = owner.control("advanced_invite", id=fid)["invite"]
        joined = member.control("advanced_join", invite=invitation,
                                peer_host=LOOPBACK, remote_port=owner.peer_port)["id"]
        wait_for("advanced join request", 20,
                 lambda: owner.control("advanced_pending", id=fid)["requests"])
        [request] = owner.control("advanced_pending", id=fid)["requests"]
        owner.control("advanced_set_member", id=fid, member=request["id"],
                      action="approve", role="read")
        wait_for("advanced reader approval", 20,
                 lambda: member.control("advanced_state", id=joined)["role"] == "read")
        pid = member.http("GET", "client")["peerid"]
        wait_for("advanced member name", 20, lambda: (
            (row := self.roster(owner, fid).get(pid)) is not None
            and row["online"] and row["name"] == "Member"
        ))
        member.stop()
        wait_for("advanced member is offline but still known", 20,
                 lambda: not self.roster(owner, fid)[pid]["online"])
        self.assertEqual(self.roster(owner, fid)[pid]["name"], "Member")

    @unittest.skipUnless(shutil.which("chromium") and shutil.which("node"), "Chromium and Node are required")
    @requires_version("rustle", feature="web")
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
        with subprocess.Popen(
            ["node", str(Path(__file__).with_name("chromium_dashboard.mjs")),
             shutil.which("chromium"), str(profile), f"http://{LOOPBACK}:{owner.http_port}/gui/"],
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
                _, error = browser.communicate(timeout=25)
                self.assertEqual(browser.returncode, 0, msg=error)
            finally:
                if browser.poll() is None:
                    browser.kill()
                    browser.communicate()
