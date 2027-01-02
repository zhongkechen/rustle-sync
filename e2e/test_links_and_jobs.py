# SPDX-License-Identifier: MPL-2.0

"""Hosted sharing links and one-time jobs."""

import base64
from hashlib import sha256
import json
import re
import subprocess
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import Request

from client_adapters import AdapterHTTPError, HTTP, LOOPBACK
from disk_contract import data
from fixtures import DaemonTestCase
from http_helpers import legacy_session, raw_request, wait_until
from profiles import requires_version

LINK_URL = "https://links.example.invalid/sharing/open/"
DISCOVERY_OFF = {"searchlan": False, "searchdht": False, "usetracker": False, "relay": False}


JOB_STATE_SEEDING = 7


class LinkAndJobTests(DaemonTestCase):
    @requires_version("rustle", feature="jobs")
    def test_job_stages_only_indexable_files(self):
        sender = self.start_node("sender")
        receiver = self.start_node("receiver", command=self.peer_command)
        source = self.root / "source"
        source.mkdir()
        marker = (b"Rustle Sync placeholder v1\n"
                  b"The file is not on this device. Use Download in the Rustle Sync Web UI.\n"
                  + b"a" * 64 + b"\n")
        (source / ".sync").mkdir()
        (source / ".sync" / "IgnoreList").write_bytes(b"*\n")
        (source / "missing.rsls").write_bytes(marker)
        (source / "old.rustlelink").write_bytes(marker)
        (source / "pending.!sync").write_bytes(b"unfinished")
        ordinary = {"report": b"hello", "ordinary.rsls": b"real file"}
        for name, content in ordinary.items():
            (source / name).write_bytes(content)

        host = f"{LOOPBACK}:{sender.peer_port}"
        request = {"paths": [str(source)], "known_hosts": [host], "searchlan": False}
        sent = sender.http("POST", "jobs/send", request)
        expected = len(ordinary), sum(map(len, ordinary.values()))
        self.assertEqual((sent["files_count"], sent["size"]), expected)
        parsed = sender.http("POST", "jobs/parse", {"link": sent["link"]})
        self.assertEqual((parsed["files_count"], parsed["size"]), expected)
        receiver.control("job_receive", link=sent["link"], path=str(receiver.share),
                         searchlan=False)
        dest = receiver.share / source.name
        self.assertTrue(wait_until(
            lambda: all((dest / name).is_file() and (dest / name).read_bytes() == content
                        for name, content in ordinary.items()), timeout=45.0))
        self.assertEqual(sorted(p.name for p in dest.iterdir()), sorted(ordinary))
        self.assertEqual((source / "missing.rsls").read_bytes(), marker)

        empty = self.root / "empty"
        empty.mkdir()
        (empty / ".sync").mkdir()
        (empty / ".sync" / "IgnoreList").write_bytes(b"*\n")
        (empty / "missing.rsls").write_bytes(marker)
        too_deep = empty.joinpath(*(["sub"] * 31))
        too_deep.mkdir(parents=True)
        (too_deep / "unindexable").write_bytes(b"beyond the 32-component index limit")
        for path in (empty, source / "missing.rsls", source / "pending.!sync", source / ".sync"):
            with self.subTest(path=path.name):
                with self.assertRaises(AdapterHTTPError) as failure:
                    sender.http("POST", "jobs/send", {**request, "paths": [str(path)]})
                self.assertEqual(failure.exception.status, 400)
        self.assertEqual([job["id"] for job in sender.http("GET", "jobs")["jobs"]], [sent["id"]])

    @requires_version("v3", feature="jobs")
    def test_receive_job_and_registration_persist_together(self):
        sender = self.start_node("job-owner", command=self.peer_command)
        receiver = self.start_node("job-receiver")
        source = sender.share / "transfer.txt"
        source.write_bytes(b"pending transfer")
        host = f"{LOOPBACK}:{sender.peer_port}"
        sent = sender.control("job_send", **{
            "paths": [str(source)], "known_hosts": [host], "searchlan": False,
        })
        sender.stop()  # Keep the receive job active through the restart.
        request = {"link": sent["link"], "path": str(receiver.share), "searchlan": False}

        def check_empty():
            self.assertEqual(len(receiver.http("GET", "jobs")["jobs"]), 0)
            self.assertEqual(data(receiver, "SELECT id FROM transfer_jobs"), [])
            self.assertEqual(data(receiver, "SELECT id FROM folders WHERE id GLOB '__job_*'"), [])

        check_empty()
        # A failed import must not create a task that prevents the next restart.
        legacy = "rslsync://s=B" + "A" * 32 + "&fc=1"
        for suffix in ("&e=9223372036854775808", "&f=first&f=second", "&sz=9223372036854775808"):
            status, _, _ = raw_request(receiver.http_port, "POST", "/api/v2/jobs/receive",
                                       headers={"Content-Type": "application/json"},
                                       body=json.dumps({**request, "link": legacy + suffix}))
            self.assertEqual(status, 400)
            check_empty()
        job = receiver.http("POST", "jobs/receive", request)
        jid = job["id"]
        route = f"jobs/{jid}"
        receiver.stop()

        def persisted_job():
            [(raw,)] = data(receiver, "SELECT data FROM transfer_jobs WHERE id=?", (jid,))
            [(registration,)] = data(receiver, "SELECT config FROM folders WHERE id=?", ("__job_" + jid,))
            record, config = json.loads(raw), json.loads(registration)
            self.assertEqual((record["id"], record["job_type"], record["state"]), (jid, 5, 3))
            self.assertEqual(record["hosts"], [host])
            self.assertIs(type(record["created_at"]), int)
            self.assertTrue(config["service"])
            self.assertEqual(config["path"], record["staging_path"])
            self.assertTrue(config["key"] == record["key"], "job and registration keys differ")
            return record

        record = persisted_job()
        receiver.start(10)
        view = receiver.http("GET", route)
        self.assertEqual(view["state"], 3)
        receiver.http("PATCH", f"{route}/prefs", {"usehosts": False})
        receiver.stop()
        saved = persisted_job()
        self.assertFalse(saved["usehosts"])
        self.assertEqual(saved["created_at"], record["created_at"])

        receiver.start(10)
        receiver.http("DELETE", route)
        check_empty()
        receiver.stop()
        receiver.start(10)
        check_empty()

    @requires_version("v3", feature="links")
    def test_rest_and_legacy_http_api_workflows(self):
        root = self.root
        for name in ("dest1", "dest2"):
            (root / name).mkdir()
        f_legacy, f_rest = root / "legacy.txt", root / "rest.txt"
        f_legacy.write_text("via legacy /gui/?action=...", encoding="utf-8")
        f_rest.write_text("via REST /api/v2/jobs", encoding="utf-8")
        n1 = self.start_node("sender", files_default_path=str(root / "dest1"))
        n2 = self.start_node("receiver", command=self.peer_command, files_default_path=str(root / "dest2"))
        _, call = legacy_session(n1)

        def legacy1(action, **params):
            status, response = call(action, **params)
            self.assertEqual(status, 200)
            return response

        # --- 1. Legacy /gui/?action=... full workflow ---
        fp = legacy1("filejobpath")["value"]
        self.assertEqual(fp["path"], str(root / "dest1"))
        fp2 = legacy1("setfilejobpath", path=str(root / "dest2"), show_always="false")["value"]
        self.assertEqual(fp2["path"], str(root / "dest2"))
        self.assertFalse(fp2["show_always"])
        fp3 = legacy1("setfilejobpath", path=str(root / "dest2"))["value"]
        self.assertEqual(fp3, fp2)
        self.assertFalse(n1.http("GET", "jobs")["show_always"])

        mj = legacy1("addmasterjob", searchlan="false")["value"]
        jid = mj["id"]
        self.assertTrue(legacy1("addpathtojob", id=jid, path=str(f_legacy))["value"]["result"])
        cm = legacy1("commitmasterjob", id=jid, hosts=f"127.0.0.1:{n1.peer_port}")["value"]
        self.assertTrue(cm["link"].startswith("rslsync://"))
        self.assertTrue(parse_qs(cm["link"].removeprefix("rslsync://"))["s"][0].startswith("H"))

        # setjobttl (0 = no expiration) & createjoblink
        ttl_res = legacy1("setjobttl", id=jid, ttl="0")["value"]
        self.assertEqual(ttl_res["ttl"], 0)
        self.assertEqual(ttl_res["expiration"], 0)
        lnk = legacy1("createjoblink", id=jid, name="renamed-legacy.txt")["value"]
        self.assertEqual(lnk["name"], "renamed-legacy.txt")

        # parselink, getsharedfiles, jobpref/setjobpref, knownhosts isfolder=false
        parsed = legacy1("parselink", link=lnk["link"])["value"]
        self.assertEqual(parsed["name"], "renamed-legacy.txt")
        self.assertEqual(parsed["default_path"], str(root / "dest2"))
        self.assertFalse(parsed["show_always"])
        self.assertEqual(len(legacy1("getsharedfiles", id=jid)["value"]["files"]), 1)
        prefs = legacy1("setjobpref", id=jid, searchdht="true", relay="true")["value"]
        self.assertTrue(prefs["searchdht"])
        self.assertTrue(prefs["relay"])
        kh = legacy1("setknownhosts", id=jid, isfolder="false", hosts=f"127.0.0.1:{n1.peer_port}")["value"]
        self.assertEqual(kh, [{"peer": f"127.0.0.1:{n1.peer_port}"}])

        jobs_list = legacy1("getsyncjobs")["value"]["jobs"]
        self.assertTrue(any(item["id"] == jid for item in jobs_list))

        # --- 2. REST /api/v2/jobs one-shot send + receive ---
        sent = n1.http("POST", "jobs/send", {
            "paths": [str(f_rest)],
            "ttl": 3600,
            "searchlan": False,
            "known_hosts": [f"127.0.0.1:{n1.peer_port}"],
        })
        self.assertEqual(sent["state"], JOB_STATE_SEEDING)
        self.assertTrue(sent["link"].startswith("rslsync://"))
        self.assertTrue(parse_qs(sent["link"].removeprefix("rslsync://"))["s"][0].startswith("H"))

        parsed_rest = n1.http("POST", "jobs/parse", {"link": sent["link"]})
        self.assertEqual(parsed_rest["name"], "rest.txt")

        n2.control("job_receive", **{
            "link": sent["link"],
            "path": str(root / "dest2"),
            "searchlan": False,
        })
        received = root / "dest2" / "rest.txt"
        self.assertTrue(wait_until(
            lambda: received.is_file() and received.read_bytes() == f_rest.read_bytes(), timeout=15.0,
        ))

        # Client settings exposes files_default_path & share_file_ttl
        cset = n1.http("GET", "client/settings")
        self.assertEqual(cset["files_default_path"], str(root / "dest2"))
        self.assertGreater(cset["share_file_ttl"], 0)

        # Cleanup via both APIs
        legacy1("removejob", id=jid)
        n1.http("DELETE", f"jobs/{sent['id']}")
        self.assertEqual(n1.http("GET", "jobs")["jobs"], [])

        status, _, _ = raw_request(n1.http_port, "GET", f"/api/v2/jobs/{sent['id']}")
        self.assertEqual(status, 404)

    @requires_version("v3", feature="links")
    def test_landing_is_static_and_accepts_both_paths(self):
        port = next(self.ports)[1]
        invalid = subprocess.run(self.hub_command(port, "--no-tracker", "--link-path", "/sync.conf"),
                                 cwd=self.root, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(invalid.returncode, 0)
        with self.start_hub(port, "--no-tracker", "--link-path", "/custom/nested/") as origin:
            with HTTP.open(origin + "/#s=secret-placeholder", timeout=3) as root:
                original = root.read()
                self.assertNotIn(b"secret-placeholder", original)
                policy = root.headers["Content-Security-Policy"]
                for tag, directive in ((b"script", "script-src"), (b"style", "style-src")):
                    content = re.search(rb"<" + tag + rb">(.*?)</" + tag + rb">", original, re.S)[1]
                    digest = base64.b64encode(sha256(content).digest()).decode()
                    self.assertIn(directive + " 'sha256-" + digest + "'", policy)
                self.assertNotIn(b"<script src=", original)
            with HTTP.open(origin + "/link", timeout=3) as page:
                self.assertEqual(page.read(), original)
            with HTTP.open(origin + "/custom/nested/", timeout=3) as page:
                self.assertEqual(page.read(), original)
            with HTTP.open(Request(origin + "/link", method="HEAD"), timeout=3) as head:
                self.assertEqual(int(head.headers["Content-Length"]), len(original))
                self.assertEqual(head.read(), b"")
            with self.assertRaises(HTTPError) as caught:
                HTTP.open(origin + "/custom/nested/?s=should-not-be-in-a-query", timeout=3)
            with caught.exception as error:
                self.assertEqual(error.code, 400)
                self.assertEqual(error.read(), b"")
        with self.start_hub(port, "--no-tracker", "--no-link") as origin:
            with HTTP.open(origin + "/sync.conf", timeout=3) as config:
                self.assertIn(b'"trackers":[]', config.read())
            with self.assertRaises(HTTPError) as caught:
                HTTP.open(origin + "/link", timeout=3)
            with caught.exception as error:
                self.assertEqual(error.code, 404)

    @requires_version("v3", feature="links")
    def test_folder_link_join_keeps_embedded_and_additional_known_hosts(self):
        owner = self.start_node("link-owner", command=self.peer_command, link_url=LINK_URL)
        receiver = self.start_node("link-receiver")
        extra = ("127.0.0.1", 9)
        cases = []
        for field in ("link", "secret"):
            cases.append((field, None, False))
            cases.append((field, [], False))
            cases.append((field, [f"{extra[0]}:{extra[1]}"], True))
            cases.append((field, [f"{LOOPBACK}:{owner.peer_port}"], False))
        for index, (field, hosts, expect_extra) in enumerate(cases):
            with self.subTest(field=field, known_hosts=hosts):
                source = owner.root / f"share-{index}"
                source.mkdir()
                created = owner.control("share_create", path=str(source), name=f"link-{index}",
                                        version=2, **DISCOVERY_OFF)
                link = owner.control("share_link", id=created["id"],
                                     hosts=[f"{LOOPBACK}:{owner.peer_port}"])["link"]
                dest = receiver.root / f"join-{index}"
                dest.mkdir()
                payload = {"path": str(dest), field: link, "force": True, **DISCOVERY_OFF}
                if hosts is not None:
                    payload["known_hosts"] = hosts
                joined = receiver.http("POST", "folders", payload)
                self.assertIs(joined.get("iswritable"), False)
                expected = [(LOOPBACK, owner.peer_port)]
                if expect_extra:
                    expected.append(extra)
                actual = [(item["host"], item["port"]) for item in
                          receiver.http("GET", f"folders/{joined['id']}/knownhosts")["knownhosts"]]
                self.assertEqual(actual, expected)
