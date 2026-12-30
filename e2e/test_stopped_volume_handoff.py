# SPDX-License-Identifier: MPL-2.0

"""Sequential handoff of one disposable A/B volume between two targets."""

from client_adapters import LOOPBACK
from disk_contract import data, verify_ab_history
from fixtures import DaemonTestCase
from profiles import requires_version
from sync_scenarios import wait_for, write


def deployment_check(case):
    case.deployment_check = True
    return case


class StoppedVolumeHandoffTests(DaemonTestCase):
    @deployment_check
    @requires_version("v2", feature="recovery")
    def test_ab_stopped_volume_round_trip(self):
        initial = self.start_node("first-target")
        follower = self.start_node("independent-follower", command=self.peer_command)
        identity = initial.http("GET", "client")["peerid"]
        owner = initial.add("ab")
        fid = owner["id"]
        route = f"folders/{fid}"
        joined = follower.add("ab", owner["read_key"])
        # The follower remains an independent read-only endpoint and observes
        # outbound behavior, not the volume or state format being handed off.
        initial.connect(fid, follower)
        follower.connect(joined["id"], initial)
        retained = b"stable signed live record"
        deleted = b"record to delete before handoff"
        write(initial, "keep.txt", retained)
        write(initial, "gone.txt", deleted)

        def received(name, content):
            follower.alive()
            destination = follower.share / name
            return destination.is_file() and destination.read_bytes() == content

        wait_for("initial live record and pre-deletion version at follower", 20,
                 lambda: received("keep.txt", retained) and received("gone.txt", deleted))
        (initial.share / "gone.txt").unlink()
        wait_for("signed deletion propagates to live follower", 20,
                 lambda: not (follower.share / "gone.txt").exists())
        expected = {b"keep.txt": (1, len(retained)), b"gone.txt": (2, len(deleted))}

        def rows(node):
            return data(node, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,))

        def snapshot(node):
            return verify_ab_history(node, fid, owner["read_key"], expected,
                                     selective=False, write_key=owner["key"])

        def pause_stop(node):
            node.http("PATCH", "client", {"paused": True})
            self.assertTrue(node.http("GET", "client")["paused"])
            node.stop()
            self.assertEqual(node.process.poll(), 0)
            return snapshot(node)

        before = pause_stop(initial)
        # No directory copying/importing/recreation. Both target adapters are
        # configured with exactly the same root, share path and listener ports.
        alternate = self.alternate_target_command.make(
            "alternate-target", initial.root, initial.peer_port, initial.http_port,
            config=initial.config,
        )
        self.addCleanup(self.stop_node, alternate)
        self.assertEqual(alternate.state, initial.state)
        self.assertEqual(alternate.share, initial.share)

        def verify_reopened(node, saved):
            node.start(10)
            follower.alive()
            client = node.http("GET", "client")
            self.assertEqual(client["peerid"], identity)
            self.assertTrue(client["paused"], "Persisted pause was lost on handoff")
            folder = node.http("GET", route)
            self.assertEqual(folder["id"], fid)
            self.assertEqual(folder["path"], str(initial.share))
            self.assertTrue(folder["iswritable"])
            self.assertEqual(
                [(host["host"], host["port"])
                 for host in node.http("GET", route + "/knownhosts")["knownhosts"]],
                [(LOOPBACK, follower.peer_port)],
            )
            # Check the exact signed bytes before unpausing, rather than
            # allowing the independent follower to repair a lost history.
            self.assertEqual(rows(node), saved)
            self.assertEqual((node.share / "keep.txt").read_bytes(), retained)
            self.assertFalse((node.share / "gone.txt").exists())
            node.http("PATCH", "client", {"paused": False})

        def publish(node, name, content):
            write(node, name, content)
            wait_for(f"new publication {name} reaches unchanged follower", 20,
                     lambda: received(name, content))
            self.assertEqual((follower.share / "keep.txt").read_bytes(), retained)
            self.assertFalse((follower.share / "gone.txt").exists())
            expected[name.encode()] = (1, len(content))

        verify_reopened(alternate, before)
        publish(alternate, "alternate.txt", b"written after first implementation switch")
        from_alternate = pause_stop(alternate)
        self.assertEqual({p: raw for p, raw in from_alternate if p in dict(before)}, dict(before))

        verify_reopened(initial, from_alternate)
        publish(initial, "returned.txt", b"written after returning to initial implementation")
        self.assertTrue(received("alternate.txt", b"written after first implementation switch"))
        final = pause_stop(initial)
        self.assertEqual({p: raw for p, raw in final if p in dict(from_alternate)}, dict(from_alternate))
