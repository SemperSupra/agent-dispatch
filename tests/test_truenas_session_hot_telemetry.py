#!/usr/bin/env python3
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_telemetry as telemetry
from truenas_session_manifest import SessionError


def result(id, value):
    return {"jsonrpc": "2.0", "id": id, "result": value}


def event(collection=telemetry.COLLECTION, available=2048):
    return {"jsonrpc": "2.0", "method": "collection_update",
            "params": {"collection": collection, "msg": "added",
                       "fields": {"memory": {"physical_memory_total": 8192,
                                             "physical_memory_available": available},
                                  "unrelated": "not-retained"}}}


class FakeSocket:
    def __init__(self, messages):
        self.messages = iter(messages)
        self.sent = []

    def send_json(self, msg):
        self.sent.append(msg)

    def recv_json(self):
        return next(self.messages)


class HotTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.info = {"boottime": {"$date": 123}, "physmem": 8192}
        self.expected = {"guest_identity_sha256": telemetry.digest("guest-fixture"),
                         "boot_identity_sha256": telemetry.digest(self.info["boottime"]),
                         "guest_installed_memory_bytes": 8192}

    def initial(self):
        return [result(1, {"response_type": "SUCCESS"}),
                result(2, "TrueNAS-" + telemetry.VERSION),
                result(3, "guest-fixture"), result(4, self.info)]

    def final(self):
        return [result(6, None), result(7, "TrueNAS-" + telemetry.VERSION),
                result(8, "guest-fixture"), result(9, self.info)]

    def collect(self, ws):
        return telemetry.collect(ws, "synthetic-password", self.expected, 100, clock=lambda: 1)

    def test_exact_subscription_and_identity_recheck(self):
        ws = FakeSocket(self.initial() + [result(5, "subscription-id"), event()] + self.final())
        observed = self.collect(ws)
        self.assertEqual(observed["guest_available_memory_bytes"], 2048)
        self.assertTrue(observed["event_transport_identity_bound"])
        self.assertTrue(observed["post_subscription_event_observed"])
        self.assertTrue(observed["subscription_unsubscribe_acknowledged"])
        self.assertFalse(observed["source_sample_age_proven"])
        self.assertFalse(observed["resource_admission_inferred"])
        self.assertEqual([x["method"] for x in ws.sent],
                         ["auth.login_ex", "system.version", "system.host_id", "system.info",
                          "core.subscribe", "core.unsubscribe", "system.version", "system.host_id", "system.info"])
        self.assertEqual(ws.sent[4]["params"], [telemetry.COLLECTION])
        self.assertEqual(ws.sent[5]["params"], ["subscription-id"])
        self.assertNotIn("synthetic-password", str(observed))
        self.assertNotIn("not-retained", str(observed))

    def test_early_and_wrong_collection_events_not_accepted(self):
        ws = FakeSocket(self.initial() + [event(available=999), result(5, "sub"),
                        event("other", available=777), event(available=1234)] + self.final())
        self.assertEqual(self.collect(ws)["guest_available_memory_bytes"], 1234)

    def test_identity_change_before_subscription_refuses(self):
        messages = self.initial()
        messages[2] = result(3, "foreign")
        ws = FakeSocket(messages)
        with self.assertRaisesRegex(SessionError, "identity mismatch"):
            self.collect(ws)
        self.assertNotIn("core.subscribe", [x["method"] for x in ws.sent])

    def test_boot_change_after_subscription_refuses(self):
        last = self.final()
        last[-1] = result(9, {"boottime": {"$date": 999}, "physmem": 8192})
        ws = FakeSocket(self.initial() + [result(5, "sub"), event()] + last)
        with self.assertRaisesRegex(SessionError, "identity mismatch"):
            self.collect(ws)

    def test_failed_unsubscribe_refuses_and_does_not_retain_error(self):
        ws = FakeSocket(self.initial() + [result(5, "sub"), event(),
                        {"jsonrpc": "2.0", "id": 6, "error": {"secret": "sensitive"}}])
        with self.assertRaisesRegex(SessionError, "^telemetry RPC failed$"):
            self.collect(ws)

    def test_error_notification_refuses(self):
        ws = FakeSocket(self.initial() + [result(5, "sub"), {"jsonrpc": "2.0",
                        "method": "notify_unsubscribed", "params": {"collection": telemetry.COLLECTION,
                                                                   "error": {"message": "failure"}}}])
        with self.assertRaisesRegex(SessionError, "subscription terminated"):
            self.collect(ws)

    def test_message_budget_refuses_noise(self):
        ws = FakeSocket(self.initial() + [result(5, "sub")] + [event("other")] * 100)
        with self.assertRaisesRegex(SessionError, "budget exhausted"):
            self.collect(ws)

    def test_expired_deadline_refuses_before_sending(self):
        ws = FakeSocket([])
        with self.assertRaisesRegex(SessionError, "deadline"):
            telemetry.collect(ws, "fixture", self.expected, 10, clock=lambda: 10)
        self.assertEqual(ws.sent, [])

    def test_invalid_port_refuses_before_transport(self):
        with mock.patch.object(telemetry, "DeadlineSocket") as sock:
            with self.assertRaisesRegex(SessionError, "loopback binding"):
                telemetry.observe_memory(0, True, pathlib.Path("unused"), self.expected)
            sock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
