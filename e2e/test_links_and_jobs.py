# SPDX-License-Identifier: MPL-2.0

"""Hosted sharing links and one-time jobs."""

import base64
from contextlib import closing
from hashlib import sha256
import json
import re
import sqlite3
import subprocess
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import Request

from client_adapters import HTTP, LOOPBACK
from disk_contract import data
from fixtures import DaemonTestCase
from http_helpers import legacy_session, raw_request, wait_until
from profiles import requires_version


JOB_STATE_SEEDING = 7
JOB_STATE_FINISHED = 10


class LinkAndJobTests(DaemonTestCase):
    @requires_version("rustle", feature="jobs")
    def test_receive_job_and_registration_commit_and_roll_back_together(self):
        sender = self.start_node("job-owner", command=self.peer_command)
        receiver = self.start_node("job-receiver")
        source = sender.share / "transfer.txt"
        source.write_bytes(b"pending transfer")
        host = f"{LOOPBACK}:{sender.peer_port}"
        sent = sender.http("POST", "jobs/send", {
            "paths": [str(source)], "known_hosts": [host], "searchlan": False,
        })
        sender.stop()  # Keep the receive job active through the restart.
        request = {"link": sent["link"], "path": str(receiver.share), "searchlan": False}
        receiver.stop()
        database = receiver.state / "rustle-sync.sqlite3"

        def check_empty():
            self.assertEqual(len(receiver.http("GET", "jobs")["jobs"]), 0)
            self.assertEqual(data(receiver, "SELECT id FROM transfer_jobs"), [])
            self.assertEqual(data(receiver, "SELECT id FROM folders WHERE id GLOB '__job_*'"), [])

        # Fail the job write without depending on the order of the two inserts.
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TRIGGER reject_job AFTER INSERT ON transfer_jobs
                          BEGIN SELECT RAISE(ABORT, 'test job write failed'); END""")
        receiver.start(10)
        status, _, body = raw_request(receiver.http_port, "POST", "/api/v2/jobs/receive",
                                      headers={"Content-Type": "application/json"}, body=json.dumps(request))
        self.assertEqual(status, 500)
        self.assertEqual(json.loads(body), {"status": 500, "error": "Storage operation failed"})
        check_empty()
        receiver.stop()
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("DROP TRIGGER reject_job")

        receiver.start(10)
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
        record["future_extension"] = {"kept": True}
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE transfer_jobs SET data=? WHERE id=?", (json.dumps(record), jid))
        receiver.start(10)
        view = receiver.http("GET", route)
        self.assertEqual(view["state"], 3)
        self.assertNotIn("future_extension", view)
        receiver.http("PATCH", f"{route}/prefs", {"usehosts": False})
        receiver.stop()
        saved = persisted_job()
        self.assertFalse(saved["usehosts"])
        self.assertEqual(saved["created_at"], record["created_at"])
        self.assertEqual(saved["future_extension"], record["future_extension"])

        receiver.start(10)
        receiver.http("DELETE", route)
        check_empty()
        receiver.stop()
        receiver.start(10)
        check_empty()

    @requires_version("rustle", feature="links")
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

        parsed_rest = n2.http("POST", "jobs/parse", {"link": sent["link"]})
        self.assertEqual(parsed_rest["name"], "rest.txt")

        recvd = n2.http("POST", "jobs/receive", {
            "link": sent["link"],
            "path": str(root / "dest2"),
            "searchlan": False,
        })
        self.assertTrue(
            wait_until(lambda: n2.http("GET", f"jobs/{recvd['id']}")["state"] == JOB_STATE_FINISHED, timeout=15.0)
        )
        self.assertEqual((root / "dest2" / "rest.txt").read_text(encoding="utf-8"), "via REST /api/v2/jobs")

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

    @requires_version("rustle", feature="links")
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
