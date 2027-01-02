# SPDX-License-Identifier: MPL-2.0
"""Service feature behavior and documented state after a daemon restart."""

from contextlib import closing
import json
import sqlite3
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from disk_contract import data, decode, verify_private_keys, verify_signed_acl

from advanced import absent_through
from wait_policy import quiet_window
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
                master = peer.control("master_create", **{"name": "Portable identity", "searchlan": False})
                node.http("POST", "master", {
                    "secret": master["secret"], "defaultsynclevel": 2, "searchlan": False,
                    "known_hosts": [f"127.0.0.1:{peer.peer_port}"],
                })
                wait_for("both linked devices", 20, lambda: len(node.http("GET", "master/devices")["devices"]) == 2)
                fid = "__master__"
            else:
                master = peer.control("share_create", **{"path": str(peer.share), "encrypted": True})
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


def add_job_extensions(node, jid, record):
    record["extra"] = {"kept": True}
    for src in record["sources"]:
        src["extra"] = {"source": src["src_path"]}
        for item in src["files"]:
            item["extra"] = {"file": item["path"]}
    for item in record["delivered_files"]:
        item["extra"] = {"destination": item["dest_path"]}
    with closing(sqlite3.connect(node.state / "rustle-sync.sqlite3")) as db, db:
        db.execute("UPDATE transfer_jobs SET data=? WHERE id=?", (json.dumps(record), jid))


def check_job_extensions(node, jid, record):
    [(raw,)] = data(node, "SELECT data FROM transfer_jobs WHERE id=?", (jid,))
    saved = json.loads(raw)
    assert saved["extra"] == record["extra"]
    assert saved["sources"] == record["sources"]
    assert saved["delivered_files"] == record["delivered_files"]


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
            add_job_extensions(sender, sid, record)

            sender.start(10)
            assert sender.http("GET", "client")["peerid"] == pid
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            sender.http("PATCH", f"jobs/{sid}/prefs", {"searchlan": False})
            check_job_extensions(sender, sid, record)
            receiver.start(10)
            receiver.control("job_receive", **{"path": str(receiver.share),
                          "link": send["link"], "searchlan": False})
            destination = receiver.share / "fixture.dat"
            wait_for("peer receives the target's staged file after sender restart", 20, lambda:
                     destination.is_file() and destination.read_bytes() == payload)
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            assert staged.read_bytes() == payload
        finally:
            receiver.stop()
            sender.stop()


def exercise_receive_job(target_command, peer_command):
    with TemporaryDirectory(prefix="rustle-receive-job-restart-") as tmp:
        root = Path(tmp)
        ports = allocate_ports(4)
        receiver = target_command.make("receiver", root / "receiver", *ports[:2])
        sender = peer_command.make("sender", root / "sender", *ports[2:])
        payload = b"receive job survives restart" * 4096
        try:
            sender.start(10)
            source = sender.share / "fixture.dat"
            source.write_bytes(payload)
            send = sender.control("job_send", **{"paths": [str(source)], "ttl": 3600,
                              "searchlan": False, "known_hosts": [f"{LOOPBACK}:{sender.peer_port}"]})
            sender.stop()  # An offline sender makes the waiting state observable.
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

            [(raw,)] = data(receiver, "SELECT data FROM transfer_jobs WHERE id=?", (rid,))
            record = json.loads(raw)
            add_job_extensions(receiver, rid, record)

            # A finished job and the delivered file remain available without
            # the peer.
            receiver.start(10)
            finished = receiver.http("GET", f"jobs/{rid}")
            assert finished["id"] == rid and finished["type"] == 5 and finished["state"] == 10
            assert finished["progress"] == 100
            [delivered] = receiver.http("GET", f"jobs/{rid}/files")["files"]
            assert (delivered["name"], delivered["path"], delivered["size"]) == (
                "fixture.dat", str(destination), len(payload))
            assert [p.name for p in receiver.share.iterdir()] == ["fixture.dat"]
            receiver.http("PATCH", f"jobs/{rid}/prefs", {"searchlan": False})
            check_job_extensions(receiver, rid, record)
            receiver.http("DELETE", f"jobs/{rid}")
            assert receiver.http("GET", "jobs")["jobs"] == []
            assert destination.read_bytes() == payload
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
        try:
            for node in nodes:
                node.start(10)
            identity_id = owner.http("GET", "client")["peerid"]
            oid = owner.control("advanced_create")["id"]

            def join(node):
                token = owner.control("advanced_invite", id=oid)["invite"]
                joined = node.control("advanced_join", invite=token, peer_host=LOOPBACK,
                                      remote_port=owner.peer_port)["id"]
                wait_for("pending request", 20,
                         lambda: owner.control("advanced_pending", id=oid)["requests"])
                [request] = owner.control("advanced_pending", id=oid)["requests"]
                return request["id"], joined

            def decision(member_id, action, role=None):
                attrs = {} if role is None else {"role": role}
                owner.control("advanced_set_member", id=oid, member=member_id, action=action, **attrs)

            muser, member_share = join(member)
            owner.stop()
            owner.start(10)
            assert owner.http("GET", "client")["peerid"] == identity_id
            assert [req["id"] for req in owner.control("advanced_pending", id=oid)["requests"]] == [muser]
            decision(muser, "approve", "write")
            member.after_approval(10)
            wait_for("member observes write access after owner restart", 20, lambda:
                     member.control("advanced_state", id=member_share)["role"] == "write")
            signed_payload = b"signed member fixture"
            (member.share / "authorized.dat").write_bytes(signed_payload)
            written = owner.share / "authorized.dat"
            wait_for("target accepts the approved member's write", 20, lambda:
                     written.is_file() and written.read_bytes() == signed_payload)
            duser, _ = join(denied)
            decision(duser, "deny")
            decision(muser, "revoke")

            owner.stop()
            [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder=?", (oid,))
            value = decode(raw)
            assert value[b"protocol"] == b"advanced"
            assert type(value[b"version"]) is int and value[b"version"] == 1
            identity = value[b"identity"]
            verify_private_keys(identity)
            verify_signed_acl(value[b"acl"], value[b"root"])
            assert not list((owner.state / "advanced").glob("*.acl"))
            assert not list((owner.state / "advanced").glob("*.state"))
            assert value[b"members"][bytes.fromhex(duser)][b"denied"] == 1
            assert value[b"members"][bytes.fromhex(muser)][b"access_cert"]
            assert data(owner, "SELECT entry FROM files WHERE folder=?", (oid,))

            owner.start(10)
            assert owner.http("GET", "client")["peerid"] == identity_id
            assert owner.control("advanced_state", id=oid)["role"] == "owner"
            assert written.read_bytes() == signed_payload
            assert not (denied.share / "authorized.dat").exists()
            (owner.share / "must-not-leak.dat").write_bytes(b"post-revocation")
            absent_through(member, owner, "must-not-leak.dat", quiet_window(1))
            absent_through(denied, owner, "must-not-leak.dat", quiet_window(1))
            owner.stop()
            [(raw,)] = data(owner, "SELECT data FROM advanced_shares WHERE folder=?", (oid,))
            value = decode(raw)
            assert value[b"protocol"] == b"advanced"
            assert type(value[b"version"]) is int and value[b"version"] == 1
            assert value[b"identity"] == identity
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
            node.connect(ordinary["id"], peer)
            ordinary_baseline = b"ordinary share before disconnect"
            (node.share / "ordinary-baseline.txt").write_bytes(ordinary_baseline)
            ordinary_copy = peer.share / "ordinary-baseline.txt"
            wait_for("unrelated share syncs before restart", 20,
                     lambda: ordinary_copy.is_file() and ordinary_copy.read_bytes() == ordinary_baseline)
            advanced_path = node.root / "advanced"
            advanced_path.mkdir()
            advanced_id = node.http("POST", "advanced", {
                "path": str(advanced_path), "searchlan": False,
            })["id"]
            invitation = node.control("advanced_invite", id=advanced_id)["invite"]
            member_path = peer.root / "advanced"
            member_path.mkdir()
            peer.control("advanced_join", invite=invitation, path=str(member_path),
                         peer_host=LOOPBACK, remote_port=node.peer_port)
            wait_for("advanced join request", 20,
                     lambda: node.control("advanced_pending", id=advanced_id)["requests"])
            [request] = node.control("advanced_pending", id=advanced_id)["requests"]
            node.control("advanced_set_member", id=advanced_id, member=request["id"],
                         action="approve", role="read")
            baseline = b"advanced share before disconnect"
            (advanced_path / "baseline.txt").write_bytes(baseline)
            copied = member_path / "baseline.txt"
            wait_for("owner serves approved reader before disconnect", 20,
                     lambda: copied.is_file() and copied.read_bytes() == baseline)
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

    @requires_version("v2", feature="sync")
    def test_startup_shared_folder_preserves_saved_preferences_and_hosts(self):
        owner = self.start_node("startup-owner", command=self.peer_command)
        created = owner.add("ab")
        first_payload = b"read-only enrollment through startup config"
        (owner.share / "startup.txt").write_bytes(first_payload)

        target = self.make_node("startup-target")
        original_host = f"{LOOPBACK}:{owner.peer_port}"
        target.config["shared_folders"] = [{
            "dir": str(target.share), "secret": created["read_key"],
            "known_hosts": [original_host],
            "search_lan": False, "use_dht": False, "use_tracker": False,
            "use_relay_server": False, "use_sync_trash": True,
        }]
        target.start(10)

        def registration():
            folders = target.http("GET", "folders")["folders"]
            self.assertEqual(len(folders), 1)
            folder = folders[0]
            self.assertEqual(folder["path"], str(target.share))
            self.assertIs(folder["iswritable"], False)
            return folder["id"]

        fid = registration()
        route = f"folders/{fid}"
        hosts = route + "/knownhosts"
        prefs = route + "/prefs"

        def check_settings(port, trash):
            self.assertEqual(registration(), fid)
            preferences = target.http("GET", prefs)
            expected = {"searchlan": False, "searchdht": False, "usetracker": False,
                        "relay": False, "usehosts": True, "deletetotrash": trash}
            self.assertEqual({key: preferences[key] for key in expected}, expected)
            self.assertEqual([(host["host"], host["port"])
                              for host in target.http("GET", hosts)["knownhosts"]],
                             [(LOOPBACK, port)])

        check_settings(owner.peer_port, True)
        first = target.share / "startup.txt"
        wait_for("startup-config reader receives original file", 20,
                 lambda: first.is_file() and first.read_bytes() == first_payload)

        # Only the saved address will lead to the new writer. It is not even
        # started until after the reader stops, so no previously discovered
        # address or existing connection to that writer can mask a regression.
        replacement = self.make_node("startup-replacement", command=self.peer_command)
        saved_host = f"{LOOPBACK}:{replacement.peer_port}"
        target.http("PATCH", prefs, {"deletetotrash": False})
        target.http("DELETE", hosts)
        target.http("POST", hosts, {"host": LOOPBACK, "port": replacement.peer_port})
        check_settings(replacement.peer_port, False)
        target.stop()

        def check_disk():
            [(saved_id, raw)] = data(target, "SELECT id, config FROM folders")
            self.assertEqual(saved_id, fid)
            saved = json.loads(raw)
            self.assertEqual(saved["id"], fid)
            self.assertEqual(saved["path"], str(target.share))
            self.assertTrue(saved["key"] == created["read_key"],
                            "persisted share key differs from enrollment key")
            self.assertEqual(saved["hosts"], [saved_host])
            self.assertIs(saved["deletetotrash"], False)
            self.assertIs(saved["usehosts"], True)
            for flag in ("searchlan", "searchdht", "usetracker", "relay"):
                self.assertIs(saved[flag], False)

        check_disk()
        replacement.start(10)
        replacement_id = replacement.add("ab", created["key"])["id"]
        replacement.connect(replacement_id, owner)
        old_file = replacement.share / first.name
        wait_for("replacement writer receives original file", 20,
                 lambda: old_file.is_file() and old_file.read_bytes() == first_payload)
        owner.stop()

        second_payload = b"new file available only at the saved peer address"
        (replacement.share / "after-restart.txt").write_bytes(second_payload)
        # Keep the original startup JSON unchanged on restart.
        target.start(10)
        check_settings(replacement.peer_port, False)
        second = target.share / "after-restart.txt"
        wait_for("restarted reader reaches saved known host", 20,
                 lambda: second.is_file() and second.read_bytes() == second_payload)
        self.assertEqual(first.read_bytes(), first_payload)
        target.stop()
        check_disk()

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
        identity = peer.control("master_create", **{"name": "Original identity", **discovery})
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

    @requires_version("v3", feature="jobs")
    def test_receive_job_management_and_file_retention_after_restart(self):
        exercise_receive_job(self.command, self.peer_command)

    @requires_version("v3", feature="advanced")
    def test_advanced_acl_disk_contract_and_restart(self):
        exercise_advanced(self.command, self.peer_command)

    @requires_version("v3", feature="advanced")
    def test_disconnected_advanced_share_reopens_after_restart(self):
        exercise_disconnected_advanced(self.command, self.peer_command)

    def join_advanced_reader(self):
        peer = self.start_node("owner", command=self.peer_command)
        target = self.start_node("member", enable_dht=False)
        discovery = {"searchlan": False, "usetracker": False}
        oid = peer.control("advanced_create", **{
            "path": str(peer.share), **discovery,
        })["id"]
        invite = peer.control("advanced_invite", id=oid)["invite"]
        mid = target.http("POST", "advanced", {
            "path": str(target.share), "invite": invite,
            "address": f"{LOOPBACK}:{peer.peer_port}", **discovery,
        })["id"]

        def requests():
            return peer.control("advanced_pending", id=oid)["requests"]

        wait_for("owner has the request to act on", 20, requests)
        [request] = requests()
        return peer, target, oid, mid, request["id"]

    def assert_advanced_member_disk(self, target, mid, *, denied):
        [(raw,)] = data(target, "SELECT data FROM advanced_shares WHERE folder=?", (mid,))
        value = decode(raw)
        self.assertEqual(value[b"protocol"], b"advanced")
        self.assertIs(type(value[b"version"]), int)
        self.assertEqual(value[b"version"], 1)
        verify_private_keys(value[b"identity"])
        if denied:
            self.assertEqual(value[b"denied"], 1)
            self.assertEqual(value[b"invite"], b"")
        else:
            verify_signed_acl(value[b"acl"], value[b"root"])
        self.assertFalse(list((target.state / "advanced").glob("*.acl")))
        self.assertFalse(list((target.state / "advanced").glob("*.state")))
        return value[b"identity"]

    @requires_version("v3", feature="advanced")
    def test_advanced_member_pending_and_revoked_survive_restart(self):
        owner, target, oid, mid, member = self.join_advanced_reader()
        identity = target.http("GET", "client")["peerid"]

        def state():
            return target.control("advanced_state", id=mid)["role"]

        target.stop()
        target.start(10)
        self.assertEqual(target.http("GET", "client")["peerid"], identity)
        self.assertEqual(state(), "pending")
        owner.control("advanced_set_member", id=oid, member=member, action="approve", role="write")
        wait_for("target becomes an approved writer", 20, lambda: state() == "write")
        payload = b"keep local data after revocation"
        local = target.share / "retained.dat"
        local.write_bytes(payload)
        observed = owner.share / local.name
        wait_for("target publishes before revocation", 20, lambda:
                 observed.is_file() and observed.read_bytes() == payload)

        owner.control("advanced_set_member", id=oid, member=member, action="revoke")
        wait_for("target records revocation", 20, lambda: state() == "revoked")
        target.stop()
        stored_identity = self.assert_advanced_member_disk(target, mid, denied=False)
        owner.stop()
        target.start(10)
        self.assertEqual(target.http("GET", "client")["peerid"], identity)
        self.assertEqual(state(), "revoked")
        self.assertEqual(local.read_bytes(), payload)
        target.stop()
        self.assertEqual(self.assert_advanced_member_disk(target, mid, denied=False), stored_identity)

    @requires_version("v3", feature="advanced")
    def test_advanced_member_denial_survives_restart(self):
        owner, target, oid, mid, member = self.join_advanced_reader()
        identity = target.http("GET", "client")["peerid"]

        def state():
            return target.control("advanced_state", id=mid)["role"]

        owner.control("advanced_set_member", id=oid, member=member, action="deny")
        wait_for("target records the denial", 20, lambda: state() == "denied")
        target.stop()
        stored_identity = self.assert_advanced_member_disk(target, mid, denied=True)
        owner.stop()
        target.start(10)
        self.assertEqual(target.http("GET", "client")["peerid"], identity)
        self.assertEqual(state(), "denied")
        target.stop()
        self.assertEqual(self.assert_advanced_member_disk(target, mid, denied=True), stored_identity)

    @requires_version("v3", feature="advanced")
    def test_advanced_reader_uses_second_known_host_after_restart(self):
        owner, target, oid, mid, member = self.join_advanced_reader()
        owner.control("advanced_set_member", id=oid, member=member, action="approve", role="read")
        wait_for("target is approved", 20, lambda:
                 target.control("advanced_state", id=mid)["role"] == "read")
        hosts = f"folders/{mid}/knownhosts"
        target.http("DELETE", hosts)
        with socket.socket() as unused:
            # Reserve but do not listen: no other fixture can claim this
            # address, and only the second configured host can serve files.
            unused.bind((LOOPBACK, 0))
            unused_port = unused.getsockname()[1]
            for port in (unused_port, owner.peer_port):
                target.http("POST", hosts, {"host": LOOPBACK, "port": port})
            target.stop()
            payload = b"second host reached after restart"
            (owner.share / "fallback.txt").write_bytes(payload)
            target.start(10)
            self.assertEqual([h["port"] for h in target.http("GET", hosts)["knownhosts"]],
                             [unused_port, owner.peer_port])
            received = target.share / "fallback.txt"
            wait_for("target uses second configured host", 20, lambda:
                     received.is_file() and received.read_bytes() == payload)

    @requires_version("v2", feature="diagnostics")
    def test_diagnostics_disk_contract_and_restart(self):
        exercise_diagnostics(self.command, self.peer_command)
