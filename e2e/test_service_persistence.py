# SPDX-License-Identifier: MPL-2.0
"""Service feature behavior and documented state after a daemon restart."""

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from disk_contract import data, decode, verify_private_keys, verify_signed_acl

from advanced import absent_through
from client_adapters import LOOPBACK
from compat import allocate_ports
from sync_scenarios import wait_for


from fixtures import DaemonTestCase
from http_helpers import raw_request
from profiles import requires_version


def ciphertext(path):
    return {p.name: p.read_bytes() for p in path.iterdir() if p.is_file() and not p.name.startswith(".")}


def exercise(target_command, peer_command, feature):
    with TemporaryDirectory(prefix="rustle-feature-restart-") as tmp:
        root = Path(tmp)
        ports = allocate_ports(6)
        node = target_command.make("restart", root / "node", *ports[:2])
        peer = peer_command.make("owner", root / "peer", *ports[2:4])
        readers = []
        try:
            node.start(10)
            peer.start(10)
            pid = node.http("GET", "client")["peerid"]
            if feature == "master":
                master = peer.http("POST", "master", {"name": "Portable identity", "searchlan": False})
                node.http("POST", "master", {
                    "secret": master["secret"], "defaultsynclevel": 2, "searchlan": False,
                    "known_hosts": [f"127.0.0.1:{peer.peer_port}"],
                })
                wait_for("both linked devices", 20, lambda: len(node.http("GET", "master/devices")["devices"]) == 2)
                fid = "__master__"
            else:
                master = peer.http("POST", "folders", {"path": str(peer.share), "encrypted": True})
                fid = node.add("def", master["encryptsecret"])["id"]
                node.connect(fid, peer)
                (peer.share / "one.dat").write_bytes(b"first immutable ciphertext fixture" * 2048)
                wait_for("F ciphertext", 20, lambda: ciphertext(node.share))

            node.stop()
            [(raw,)] = data(node, "SELECT config FROM folders WHERE id=?", (fid,))
            config = json.loads(raw)
            assert config["id"] == fid
            assert not (node.state / "state.json").exists()
            old_index = data(node, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,))
            assert old_index
            if feature == "master":
                identity = Path(config["path"]) / "identity.dat"
                identity_bytes = identity.read_bytes()
                assert config["service"] and config["key"].startswith("M")
            else:
                assert config["key"].startswith("F") and not config["service"]
                initial_ciphertext = ciphertext(node.share)
                assert initial_ciphertext and "one.dat" not in initial_ciphertext
                (peer.share / "two.dat").write_bytes(b"received after restart" * 2048)

            for _ in range(2):

                node.start(10)
                assert node.http("GET", "client")["peerid"] == pid
                if feature == "master":
                    status = node.http("GET", "master")
                    assert status["identity_name"] == "Portable identity"
                    assert len(node.http("GET", "master/devices")["devices"]) == 2
                    assert identity.read_bytes() == identity_bytes
                else:
                    details = node.http("GET", f"folders/{fid}")
                    assert details["id"] == fid
                    wait_for("F sync after restart", 20,
                             lambda: len(ciphertext(node.share)) >= 2)
                    for name, payload in initial_ciphertext.items():
                        assert (node.share / name).read_bytes() == payload
                node.stop()

            if feature == "master":

                node.start(10)
                node.http("DELETE", "master")
                node.stop()
                assert not data(node, "SELECT id FROM folders WHERE id=?", (fid,))
            else:
                peer.stop()
                node.start(10)
                reader = peer_command.make("reader", root / "reader", *ports[4:])
                readers.append(reader)
                reader.start(10)
                joined = reader.add("def", master["rosecret"])
                reader.connect(joined["id"], node)
                wait_for("reader restores from the restarted replica", 20, lambda:
                         (reader.share / "two.dat").is_file()
                         and (reader.share / "two.dat").read_bytes() == b"received after restart" * 2048)
        finally:
            for process in [*readers, node, peer]:
                process.stop()


def exercise_jobs(target_command, peer_command):
    with TemporaryDirectory(prefix="rustle-job-restart-") as tmp:
        root = Path(tmp)
        ports = allocate_ports(4)
        sender = target_command.make("sender", root / "sender", *ports[:2])
        receiver = peer_command.make("receiver", root / "receiver", *ports[2:])
        payload = b"job survives restart" * 4096
        try:
            sender.start(10)
            pid = sender.http("GET", "client")["peerid"]
            source = sender.share / "fixture.dat"
            source.write_bytes(payload)
            send = sender.http("POST", "jobs/send", {"paths": [str(source)], "ttl": 3600,
                              "searchlan": False, "known_hosts": [f"127.0.0.1:{sender.peer_port}"]})
            assert send["state"] == 7
            sid = send["id"]
            sender.stop()
            [(raw,)] = data(sender, "SELECT data FROM transfer_jobs WHERE id=?", (sid,))
            record = json.loads(raw)
            assert record["job_type"] == 4 and record["state"] == 7
            assert record["sources"][0]["files"][0]["tree_path"] == "fixture.dat"
            staged = Path(record["staging_path"]) / "fixture.dat"
            assert staged.read_bytes() == payload
            assert Path(record["staging_path"]).name == "staging"
            assert data(sender, "SELECT id FROM folders WHERE id=?", ("__job_" + sid,))

            sender.start(10)
            assert sender.http("GET", "client")["peerid"] == pid
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            sender.stop()
            receiver.start(10)
            received = receiver.http("POST", "jobs/receive", {"path": str(receiver.share),
                                     "link": send["link"], "searchlan": False})
            rid = received["id"]
            receiver.stop()

            receiver.start(10)
            waiting = receiver.http("GET", f"jobs/{rid}")
            assert waiting["id"] == rid and waiting["type"] == 5 and waiting["state"] == 3
            assert waiting["path"] == str(receiver.share)
            assert [job["id"] for job in receiver.http("GET", "jobs")["jobs"]] == [rid]
            assert not (receiver.share / "fixture.dat").exists()
            sender.start(10)
            wait_for("transferred staged file", 20, lambda:
                     receiver.http("GET", f"jobs/{rid}")["state"] == 10)
            destination = receiver.share / "fixture.dat"
            assert destination.read_bytes() == payload
            receiver.stop()
            sender.stop()

            # A finished job and the delivered file remain available without
            # the sender. The peer need not expose how it stored either.
            receiver.start(10)
            finished = receiver.http("GET", f"jobs/{rid}")
            assert finished["id"] == rid and finished["type"] == 5 and finished["state"] == 10
            assert finished["progress"] == 100
            [delivered] = receiver.http("GET", f"jobs/{rid}/files")["files"]
            assert (delivered["name"], delivered["path"], delivered["size"]) == (
                "fixture.dat", str(destination), len(payload))
            assert [p.name for p in receiver.share.iterdir()] == ["fixture.dat"]
            receiver.http("DELETE", f"jobs/{rid}")
            assert receiver.http("GET", "jobs")["jobs"] == []
            assert destination.read_bytes() == payload

            sender.start(10)
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            assert staged.read_bytes() == payload
        finally:
            receiver.stop()
            sender.stop()


def exercise_advanced(target_command, peer_command):
    with TemporaryDirectory(prefix="rustle-advanced-restart-") as tmp:
        root = Path(tmp)
        # Reserve every fixture port together so no restarted daemon can
        # masquerade as another fixture under a recycled loopback address.
        ports = allocate_ports(6)
        owner = target_command.make("owner", root / "owner", *ports[:2])
        member = peer_command.make("member", root / "member", *ports[2:4])
        denied = peer_command.make("denied", root / "denied", *ports[4:])
        nodes = (owner, member, denied)
        identities = {}
        try:
            for node in nodes:
                node.start(10)
                identities[node] = node.http("GET", "client")["peerid"]
            oid = owner.control("advanced_create")["id"]

            def join(node):
                token = owner.control("advanced_invite", id=oid)["invite"]
                fid = node.control("advanced_join", invite=token, peer_host=LOOPBACK,
                                   remote_port=owner.peer_port)["id"]
                wait_for("pending request", 20,
                         lambda: owner.control("advanced_pending", id=oid)["requests"])
                [request] = owner.control("advanced_pending", id=oid)["requests"]
                return fid, request["id"]

            def decision(target, action, role=None):
                attrs = {} if role is None else {"role": role}
                owner.control("advanced_set_member", id=oid, member=target, action=action, **attrs)

            def role(node, fid):
                return node.control("advanced_state", id=fid)["role"]

            def restart_all():
                for node in nodes:
                    node.stop()

                for node in nodes:
                    node.start(10)
                    assert node.http("GET", "client")["peerid"] == identities[node]

            mid, muser = join(member)
            restart_all()
            assert role(member, mid) == "pending"
            assert [req["id"] for req in owner.control("advanced_pending", id=oid)["requests"]] == [muser]
            decision(muser, "approve", "write")
            wait_for("approved member", 20, lambda: role(member, mid) == "write")
            (member.share / "authorized.dat").write_bytes(b"signed member fixture")
            wait_for("signed member write", 20, lambda: (owner.share / "authorized.dat").exists())
            did, duser = join(denied)
            decision(duser, "deny")
            wait_for("denied member", 20, lambda: role(denied, did) == "denied")
            decision(muser, "revoke")
            wait_for("revoked writer", 20, lambda: role(member, mid) == "revoked")

            keys = {}
            for node, fid in zip(nodes, (oid, mid, did)):
                node.stop()
                [(raw,)] = data(node, "SELECT data FROM advanced_shares WHERE folder=?", (fid,))
                value = decode(raw)
                assert value[b"protocol"] == b"advanced"
                assert type(value[b"version"]) is int and value[b"version"] == 1
                keys[node] = value[b"identity"]
                verify_private_keys(keys[node])
                if node is not denied:
                    verify_signed_acl(value[b"acl"], value[b"root"])
                else:
                    assert value[b"denied"] == 1 and value[b"invite"] == b""
                assert not list((node.state / "advanced").glob("*.acl"))
                assert not list((node.state / "advanced").glob("*.state"))
                if node is owner:
                    assert value[b"members"][bytes.fromhex(duser)][b"denied"] == 1
                    assert value[b"members"][bytes.fromhex(muser)][b"access_cert"]
                    assert data(node, "SELECT entry FROM files WHERE folder=?", (fid,))

            restart_all()
            assert role(owner, oid) == "owner"
            assert role(member, mid) == "revoked"
            assert role(denied, did) == "denied"
            assert (owner.share / "authorized.dat").read_bytes() == b"signed member fixture"
            assert not (denied.share / "authorized.dat").exists()
            (owner.share / "must-not-leak.dat").write_bytes(b"post-revocation")
            absent_through(member, owner, "must-not-leak.dat", 1)
            absent_through(denied, owner, "must-not-leak.dat", 1)
            for node, fid in zip(nodes, (oid, mid, did)):
                node.stop()
                [(raw,)] = data(node, "SELECT data FROM advanced_shares WHERE folder=?", (fid,))
                value = decode(raw)
                assert value[b"protocol"] == b"advanced"
                assert type(value[b"version"]) is int and value[b"version"] == 1
                assert value[b"identity"] == keys[node]
        finally:
            for node in nodes:
                node.stop()


def exercise_disconnected_advanced(target_command, peer_command):
    with TemporaryDirectory(prefix="rustle-disconnected-advanced-") as tmp:
        root = Path(tmp)
        ports = allocate_ports(4)
        node = target_command.make("owner", root / "owner", *ports[:2])
        peer = peer_command.make("reader", root / "reader", *ports[2:])
        try:
            node.start(10)
            peer.start(10)
            identity = node.http("GET", "client")["peerid"]
            ordinary = node.add("ab")
            reader = peer.add("ab", ordinary["read_key"])
            peer.connect(reader["id"], node)
            advanced_path = node.root / "advanced"
            advanced_path.mkdir()
            advanced_id = node.http("POST", "advanced", {
                "path": str(advanced_path), "searchlan": False,
            })["id"]
            invitation = node.control("advanced_invite", id=advanced_id)["invite"]
            member_path = peer.root / "advanced"
            member_path.mkdir()
            member_id = peer.http("POST", "advanced", {
                "path": str(member_path), "invite": invitation,
                "address": f"{LOOPBACK}:{node.peer_port}",
            })["id"]
            wait_for("advanced join request", 20,
                     lambda: node.control("advanced_pending", id=advanced_id)["requests"])
            [request] = node.control("advanced_pending", id=advanced_id)["requests"]
            node.control("advanced_set_member", id=advanced_id, member=request["id"],
                         action="approve", role="read")
            wait_for("advanced reader approval", 20,
                     lambda: peer.control("advanced_state", id=member_id)["role"] == "read")
            node.http("PATCH", f"folders/{advanced_id}", {"synclevel": 0})
            assert node.http("GET", f"folders/{advanced_id}")["synclevel"] == 0
            node.stop()
            query = "SELECT config,data FROM folders JOIN advanced_shares ON id=folder WHERE id=?"
            saved = data(node, query, (advanced_id,))
            assert json.loads(saved[0][0])["path"] is None
            state = decode(saved[0][1])
            assert state[b"invites"]
            verify_signed_acl(state[b"acl"], state[b"root"])
            assert state[b"members"][bytes.fromhex(request["id"])][b"access_cert"]
            (advanced_path / "reattached.txt").write_bytes(b"advanced share after reconnect")
            received = member_path / "reattached.txt"

            node.start(10)
            assert node.http("GET", "client")["peerid"] == identity
            shares = node.http("GET", "advanced")["shares"]
            assert shares == [
                {"id": advanced_id, "role": "owner", "name": "advanced", "path": None}
            ]
            assert node.http("GET", f"folders/{ordinary['id']}")["path"] == str(node.share)
            payload = b"ordinary share remains available"
            (node.share / "still-active.txt").write_bytes(payload)
            wait_for("unrelated share is still syncing", 20,
                     lambda: (peer.share / "still-active.txt").is_file()
                     and (peer.share / "still-active.txt").read_bytes() == payload)
            assert not received.exists(), "disconnected advanced share still served files"
            node.stop()
            assert data(node, query, (advanced_id,)) == saved

            node.start(10)
            route = f"folders/{advanced_id}"
            assert node.http("GET", route)["synclevel"] == 0
            members = node.http("GET", f"advanced/{advanced_id}/members")["members"]
            assert [(item["id"], item["role"]) for item in members] == [(request["id"], "read")]
            node.http("PATCH", route, {"path": str(advanced_path), "synclevel": 2})
            wait_for("Reconnected owner serves the approved reader", 20,
                     lambda: received.is_file() and received.read_bytes() == b"advanced share after reconnect")
            node.http("PATCH", route, {"synclevel": 0})
            node.stop()
            (advanced_path / "second.txt").write_bytes(b"after an additional restart")

            node.start(10)
            assert node.http("GET", "client")["peerid"] == identity
            assert node.http("GET", f"advanced/{advanced_id}")["role"] == "owner"
            node.http("PATCH", f"folders/{advanced_id}", {
                "path": str(advanced_path), "synclevel": 2,
            })
            assert node.http("GET", f"folders/{advanced_id}")["path"] == str(advanced_path)
            members = node.http("GET", f"advanced/{advanced_id}/members")["members"]
            assert [(item["id"], item["role"]) for item in members] == [(request["id"], "read")]
            wait_for("previously approved reader can still sync", 20,
                     lambda: (member_path / "second.txt").is_file()
                     and (member_path / "second.txt").read_bytes() == b"after an additional restart")

            # Only the second configured address reaches the owner. Restart the
            # reader so an existing session cannot mask a lost fallback.
            hosts = f"folders/{member_id}/knownhosts"
            peer.http("DELETE", hosts)
            [unused] = allocate_ports(1)
            for port in (unused, node.peer_port):
                peer.http("POST", hosts, {"host": LOOPBACK, "port": port})
            peer.stop()
            (advanced_path / "fallback.txt").write_bytes(b"second host")

            peer.start(10)
            assert [h["port"] for h in peer.http("GET", hosts)["knownhosts"]] == [unused, node.peer_port]
            wait_for("Reader uses second known host", 20,
                     lambda: (member_path / "fallback.txt").is_file()
                     and (member_path / "fallback.txt").read_bytes() == b"second host")
        finally:
            peer.stop()
            node.stop()


def exercise_diagnostics(target_command, peer_command):
    with TemporaryDirectory(prefix="rustle-diagnostics-restart-") as tmp:
        node = target_command.make("diagnostics", Path(tmp) / "node", *allocate_ports(2),
                            config={"enable_dht": True, "dht_bootstrap_nodes": ["127.0.0.1:1"]})
        try:
            node.start(10)
            node.http("PATCH", "client", {"paused": True})
            folder = node.add("ab")["id"]
            node.http("POST", f"folders/{folder}/rescan")
            node.http("POST", "client/shutdown")
            node.process.wait(timeout=10)
            saved = data(node, "SELECT id, folder, message FROM diagnostic_events ORDER BY id")
            assert any(row[1:] == (folder, "Folder rescan requested") for row in saved)
            for legacy in ("diagnostics.json", "dht.json", "trackers.json"):
                assert not (node.state / legacy).exists()
            dht_id = data(node, "SELECT value FROM settings WHERE name='dht_node_id'")
            assert len(json.loads(dht_id[0][0])) == 40

            node.start(10)
            history = node.http("GET", f"client/history?kind=folder&folder={folder}")["history"]
            assert any(event["message"] == "Folder rescan requested" for event in history)
            assert data(node, "SELECT value FROM settings WHERE name='dht_node_id'") == dht_id
        finally:
            node.stop()

class ServicePersistenceTests(DaemonTestCase):
    @requires_version("v2", feature="diagnostics")
    def test_daemon_startup_reports_a_reserved_loopback_port(self):
        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            peer_port, = allocate_ports(1)
            node = self.command.make("startup-diagnostic", self.root / "startup",
                                 peer_port, listener.getsockname()[1])
            self.addCleanup(node.stop)
            with self.assertRaisesRegex(RuntimeError, "loopback address already in use"):
                node.start(10)

    @requires_version("v2", feature="encrypted-replicas")
    def test_ciphertext_replica_disk_contract_and_restart(self):
        exercise(self.command, self.peer_command, "F")

    @requires_version("v3", feature="devices")
    def test_linked_device_disk_contract_and_restart(self):
        exercise(self.command, self.peer_command, "master")

    @requires_version("v3", feature="devices")
    def test_linked_device_management_preserves_records_after_restart(self):
        target = self.start_node("target", device_name="Target device")
        peer = self.start_node("peer", command=self.peer_command, device_name="Original device")
        discovery = {"searchlan": False, "searchdht": False, "usetracker": False, "relay": False}
        identity = peer.http("POST", "master", {"name": "Original identity", **discovery})
        target.http("POST", "master", {
            "secret": identity["secret"], "known_hosts": [f"{LOOPBACK}:{peer.peer_port}"],
            **discovery,
        })

        def devices():
            return target.http("GET", "master/devices")["devices"]

        def names():
            return {item["id"]: item["name"] for item in devices()}

        wait_for("linked identity and both devices", 25, lambda:
                 len(devices()) == 2 and target.http("GET", "master")["identity_name"] == "Original identity")
        [other] = [item for item in devices() if not item["self"]]
        [own] = [item for item in devices() if item["self"]]
        self.assertEqual(other["name"], "Original device")
        peer.stop()
        route = f"master/devices/{other['id']}"
        before = names()
        for path, body in (("master", {"identity_name": ""}), (route, {"name": ""})):
            with self.subTest(path=path):
                status, _, _ = raw_request(target.http_port, "PATCH", f"/api/v2/{path}",
                                           headers={"Content-Type": "application/json"}, body=json.dumps(body))
                self.assertEqual(status, 400)
        self.assertEqual(target.http("GET", "master")["identity_name"], "Original identity")
        self.assertEqual(names(), before)

        target.http("PATCH", "master", {"identity_name": "Renamed identity"})
        updated = target.http("PATCH", route, {"name": "Renamed device"})
        self.assertEqual((updated["id"], updated["name"]), (other["id"], "Renamed device"))
        after = {own["id"]: own["name"], other["id"]: "Renamed device"}
        self.assertEqual(names(), after)
        target.stop()
        target.start(10)
        self.assertEqual(target.http("GET", "master")["identity_name"], "Renamed identity")
        self.assertEqual(names(), after)

    @requires_version("v3", feature="jobs")
    def test_transfer_job_disk_contract_and_restart(self):
        exercise_jobs(self.command, self.peer_command)

    @requires_version("v3", feature="advanced")
    def test_advanced_acl_disk_contract_and_restart(self):
        exercise_advanced(self.command, self.peer_command)

    @requires_version("v3", feature="advanced")
    def test_disconnected_advanced_share_reopens_after_restart(self):
        exercise_disconnected_advanced(self.command, self.peer_command)

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_disk_contract_and_restart(self):
        exercise_diagnostics(self.command, self.peer_command)
