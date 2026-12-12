#!/usr/bin/env python3
"""Public-safe tests for typed operational events and live child liveness."""
import json
import pathlib
import stat
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from truenas_operation_events import EventStream, EventPolicy, Correlation, SCHEMA
import truenas_session_runner as runner


class LifecycleEventTests(unittest.TestCase):
    def events(self, policy=None, correlation=None):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = pathlib.Path(d.name) / "events.ndjson"
        stream = EventStream(path, session_id="session.1", manifest_sha256="a"*64,
                             policy=policy, correlation=correlation)
        self.addCleanup(stream.close)
        return stream, path

    def test_mandatory_transitions_survive_minimal_quiet_policy(self):
        stream, path = self.events(EventPolicy(event_verbosity="minimal",
                                                log_level="quiet",
                                                heartbeat_verbosity="minimal"))
        stream.emit("dispatch.assigned", "dispatch", capsule_id="c.1", mandatory=True)
        stream.emit("debug.optional", "dispatch", mandatory=False)
        stream.heartbeat("c.1", 1.23)
        stream.emit("reconciliation.classified", "reconciliation", status="UNCERTAIN")
        rows = [json.loads(s) for s in path.read_text().splitlines()]
        self.assertEqual([x["event_code"] for x in rows],
                         ["dispatch.assigned", "execution.heartbeat", "reconciliation.classified"])
        self.assertEqual([x["sequence"] for x in rows], [1,2,3])
        self.assertTrue(all(x["schema"] == SCHEMA for x in rows))
        self.assertTrue(all(x["event"] in ("started", "completed", "failed", "heartbeat") for x in rows))
        self.assertEqual(len({x["operation_id"] for x in rows}), 1)
        self.assertTrue(all(x["component"] == "truenas-session-runner" for x in rows))
        self.assertEqual(rows[1]["stage"], "execution")
        self.assertEqual(rows[1]["event"], "heartbeat")
        self.assertTrue(all(x["admission_proven"] is False and x["effect_proven"] is False for x in rows))
        self.assertNotIn("observed_wait_seconds", rows[1])
        self.assertEqual(rows[1]["correlation"]["trace_scope"], "session_only")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_cross_stage_labels_are_caller_supplied_not_authority(self):
        stream, path = self.events(correlation=Correlation(trace_id="trace-42",
                               work_id="work.1", delegation_id="del.2",
                               assignment_id="assign.3", attempt_id="attempt.4"))
        stream.emit("execution.child_started", "execution", capsule_id="c.2")
        row = json.loads(path.read_text().strip())
        self.assertEqual(row["correlation"]["trace_id"], "trace-42")
        self.assertEqual(row["correlation"]["attempt_id"], "attempt.4")
        self.assertEqual(row["correlation"]["trace_scope"], "caller_supplied_unverified")
        self.assertFalse(row["admission_proven"])

    def test_policy_update_and_invalid_controls_fail_closed(self):
        for value in (0,-1,301,float("nan"),float("inf"),True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EventPolicy(heartbeat_seconds=value)
        for kwargs in ({"event_verbosity":"disabled"}, {"log_level":"trace-all"},
                       {"heartbeat_verbosity":"disabled"}, {"event_min_interval_seconds": -1},
                       {"log_min_interval_seconds": 301}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                EventPolicy(**kwargs)
        stream, path = self.events()
        stream.update_policy(EventPolicy(event_verbosity="minimal", heartbeat_seconds=1))
        stream.emit("debug.excluded", "execution", mandatory=False)
        stream.heartbeat("c1", 3)
        self.assertEqual(len(path.read_text().splitlines()), 2)
        self.assertEqual(json.loads(path.read_text().splitlines()[0])["event_code"], "telemetry.policy_changed")
        with self.assertRaises(ValueError):
            stream.emit("provider.debug", "execution", diagnostic="token=secret/value")
        self.assertNotIn("secret", path.read_text())

    def test_exclusive_event_file_does_not_replace_old_evidence(self):
        stream, path = self.events()
        with self.assertRaises(FileExistsError):
            EventStream(path, session_id="session.1", manifest_sha256="a"*64)
        self.assertEqual(path.read_text(), "")

    def test_long_running_executor_emits_multiple_observed_heartbeats(self):
        seen = []
        cp = runner.run_executor(
            [sys.executable, "-c", "import time;print('secret-marker');time.sleep(2.35)"],
            None, on_heartbeat=lambda elapsed: seen.append(elapsed), heartbeat_seconds=1,
        )
        self.assertEqual(cp.returncode, 0)
        self.assertGreaterEqual(len(seen), 2)
        self.assertGreater(seen[1], seen[0])


    def test_event_and_log_frequency_controls_do_not_suppress_safety_events(self):
        import contextlib
        import io
        stream, path = self.events(EventPolicy(event_verbosity="verbose", log_level="info",
                  event_min_interval_seconds=300, log_min_interval_seconds=300))
        diagnostics = io.StringIO()
        with contextlib.redirect_stderr(diagnostics):
            stream.emit("debug.first", "observation", mandatory=False)
            stream.emit("debug.throttled", "observation", mandatory=False)
            stream.emit("dispatch.mandatory", "dispatch")
            stream.emit("reconciliation.failed", "reconciliation", status="UNCERTAIN")
            stream.heartbeat("capsule", 5)
            stream.emit("reconciliation.session_classified", "reconciliation", status="FAILED")
        events = [json.loads(v) for v in path.read_text().splitlines()]
        self.assertEqual([x["event_code"] for x in events], [
            "debug.first", "dispatch.mandatory", "reconciliation.failed",
            "execution.heartbeat", "reconciliation.session_classified"])
        self.assertEqual(events[-1]["optional_events_suppressed"], 1)
        logs = diagnostics.getvalue().splitlines()
        self.assertEqual([json.loads(v)["event_code"] for v in logs],
                         ["debug.first", "reconciliation.failed", "reconciliation.session_classified"])


if __name__ == "__main__":
    unittest.main()
