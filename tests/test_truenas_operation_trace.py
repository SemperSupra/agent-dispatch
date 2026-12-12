#!/usr/bin/env python3
"""Public-synthetic cross-venue O&M trace projection contract tests."""
from datetime import datetime, timezone
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_operation_trace as trace

IDENTITY = "a" * 64
OTHER = "b" * 64
AS_OF = datetime(2026, 12, 12, 15, 30, tzinfo=timezone.utc)


def row(stage, phase, event, op, *, at="2026-12-12T15:29:00Z",
        tid=IDENTITY, nested=False, **extra):
    result = {
        "schema": trace.SCHEMA, "timestamp": at, "component": "fixture",
        "stage": stage, "phase": phase, "event": event, "operation_id": op,
        "level": "info",
        **extra,
    }
    if nested:
        result["correlation"] = {"trace_id": tid, "trace_scope": "caller_supplied_unverified"}
    else:
        result["trace_id"] = tid
    return result


class LifecycleProjectionTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.paths = []
        self.serial = 0

    def store(self, role, rows):
        self.serial += 1
        path = pathlib.Path(self.root.name) / (role + str(self.serial) + ".jsonl")
        with path.open("x", encoding="utf-8") as file:
            file.write("\n".join(json.dumps(x) for x in rows) + "\n")
        path.chmod(0o600)
        self.paths.append((role, path))
        return path

    def project(self, threshold=90):
        return trace.reconstruct(self.paths, IDENTITY, as_of=AS_OF,
                                 max_heartbeat_age_seconds=threshold)

    def test_combine_sidecar_product_runner_without_effect_or_authority_claim(self):
        self.store("sidecar", [
            row("admission", "authorize", "started", "ad.1"),
            row("admission", "authorize", "completed", "ad.1"),
            row("dispatch", "provider", "started", "ds.1"),
            row("dispatch", "provider", "completed", "ds.1"),
            row("reconciliation", "native_readback", "completed", "rc.1")
        ])
        self.store("product", [
            row("execution", "truenas_logout", "started", "hlib.1"),
            row("execution", "truenas_logout", "heartbeat", "hlib.1"),
            row("execution", "truenas_logout", "completed", "hlib.1")
        ])
        self.store("runner", [
            row("observation", "receipt_recorded", "completed", "run.1", nested=True, sequence=1,
                payload_password="secret-no-output"),
            row("retirement", "cleanup_observed", "completed", "run.1", nested=True, sequence=2)
        ])
        result = self.project()
        self.assertEqual(result["classification"], "CORRELATED_OBSERVATION_ONLY")
        self.assertEqual(result["stages_missing"], [])
        self.assertEqual(result["heartbeat_counts"], {"sidecar": 0, "product": 1, "runner": 0})
        self.assertEqual(len(result["timeline"]), 10)
        self.assertFalse(result["source_authenticity_proven"])
        self.assertFalse(result["admission_proven"])
        self.assertFalse(result["native_execution_proven"])
        self.assertFalse(result["provider_effect_proven"])
        self.assertFalse(result["reconciliation_accepted"])
        self.assertNotIn("secret-no-output", json.dumps(result))
        self.assertEqual(result["ordering_scope"], "per_source_only_cross_host_clock_not_causal")

    def test_missing_stage_and_unrelated_trace_are_observation_gaps(self):
        self.store("sidecar", [
            row("admission", "authorize", "completed", "op.1", tid=OTHER),
            row("admission", "authorize", "completed", "op.2"),
        ])
        self.store("product", [row("execution", "native", "completed", "op.3", tid=OTHER)])
        result = self.project()
        self.assertEqual(result["classification"], "OBSERVATION_INCOMPLETE")
        self.assertIn("product", result["source_roles_missing_events"])
        self.assertIn("dispatch", result["stages_missing"])
        self.assertEqual(len(result["timeline"]), 1)

    def test_stale_open_operation_is_liveness_unknown_not_process_failure(self):
        self.store("runner", [
            row("execution", "wait", "started", "op.1", at="2026-12-12T15:00:00Z"),
            row("execution", "wait", "heartbeat", "op.1", at="2026-12-12T15:00:20Z")
        ])
        result = self.project(threshold=30)
        self.assertEqual(result["classification"], "LIVENESS_STALE_OR_LOST")
        self.assertEqual(result["stale_operation_sources"], ["runner"])
        self.assertFalse(result["provider_effect_proven"])
        self.assertFalse(result["native_execution_proven"])

    def test_terminal_operation_is_not_stale(self):
        self.store("runner", [
            row("execution", "wait", "started", "op.1", at="2026-12-12T15:00:00Z"),
            row("execution", "wait", "completed", "op.1", at="2026-12-12T15:00:01Z",
                outcome="succeeded")
        ])
        result = self.project(threshold=1)
        self.assertEqual(result["stale_operation_sources"], [])

    def test_sequence_and_identity_contract_refuses_tampering(self):
        self.store("runner", [
            row("execution", "do", "started", "op.1", nested=True, sequence=2),
            row("execution", "do", "completed", "op.1", nested=True, sequence=1),
        ])
        with self.assertRaisesRegex(ValueError, "sequence is not increasing"):
            self.project()
        self.paths.clear()
        self.store("runner", [
            row("execution", "do", "completed", "op.1", tid=OTHER, nested=True,
                trace_id=IDENTITY),
        ])
        with self.assertRaisesRegex(ValueError, "conflicting trace identities"):
            self.project()

    def test_exclusive_single_link_private_source_and_bounds(self):
        p = self.store("sidecar", [row("admission", "a", "completed", "op.1")])
        p.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "unsafe diagnostic source"):
            self.project()
        p.chmod(0o600)
        alias = pathlib.Path(self.root.name) / "alias"
        os.link(p, alias)
        with self.assertRaisesRegex(ValueError, "unsafe diagnostic source"):
            self.project()
        alias.unlink()
        self.assertEqual(len(self.project()["timeline"]), 1)
        p.write_text("x" * (trace.MAX_FILE_BYTES + 1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unsafe diagnostic source"):
            self.project()

    def test_duplicate_sources_wrong_selector_and_bad_event_refused(self):
        self.store("sidecar", [row("admission", "a", "completed", "op.1")])
        self.store("sidecar", [row("execution", "a", "completed", "op.2")])
        with self.assertRaisesRegex(ValueError, "duplicate diagnostic source"):
            self.project()
        self.paths.pop()
        with self.assertRaisesRegex(ValueError, "invalid trace selector"):
            trace.reconstruct(self.paths, "not-a-trace", as_of=AS_OF)
        self.paths.clear()
        self.store("sidecar", [row("execution", "a", "unknown", "op.1")])
        with self.assertRaisesRegex(ValueError, "unsupported event type"):
            self.project()


    def test_phase_completion_without_operation_outcome_is_not_terminal(self):
        self.store("product", [
            row("execution", "truenas_login", "started", "op.1", at="2026-12-12T15:00:00Z"),
            row("execution", "truenas_login", "completed", "op.1", at="2026-12-12T15:00:01Z"),
        ])
        result = self.project(threshold=30)
        self.assertEqual(result["classification"], "LIVENESS_STALE_OR_LOST")
        self.assertEqual(result["stale_operation_sources"], ["product"])
        self.assertFalse(result["provider_effect_proven"])

    def test_future_source_event_is_time_untrusted_not_live(self):
        self.store("runner", [
            row("execution", "wait", "started", "op.future", at="2026-12-12T16:00:00Z"),
        ])
        result = self.project(threshold=60)
        self.assertEqual(result["classification"], "SOURCE_TIME_UNTRUSTED")
        self.assertEqual(result["future_event_sources"], ["runner"])
        self.assertNotIn("runner", result["active_operation_sources"])
        self.assertFalse(result["native_execution_proven"])

    def test_long_completed_operation_without_pulses_is_observability_degraded(self):
        self.store("runner", [
            row("execution", "task", "started", "op.1", at="2026-12-12T15:00:00Z"),
            row("execution", "task", "completed", "op.1",
                at="2026-12-12T15:05:00Z", outcome="succeeded"),
        ])
        result = self.project()
        self.assertEqual(result["classification"], "OBSERVABILITY_DEGRADED")
        self.assertEqual(result["heartbeat_gap_sources"], ["runner"])
        self.assertEqual(result["stale_operation_sources"], [])
        self.assertFalse(result["reconciliation_accepted"])

    def test_backwards_same_source_clock_does_not_prove_freshness(self):
        self.store("product", [
            row("execution", "auth_login", "started", "clock.1",
                at="2026-12-12T15:28:00Z"),
            row("execution", "auth_logout", "started", "clock.1",
                at="2026-12-12T15:20:00Z"),
        ])
        result = self.project()
        self.assertEqual(result["classification"], "SOURCE_TIME_UNTRUSTED")
        self.assertEqual(result["source_time_regression_sources"], ["product"])
        self.assertNotIn("product", result["active_operation_sources"])

    def test_temporal_controls_have_explicit_bounds(self):
        self.store("runner", [
            row("execution", "task", "started", "op.1"),
        ])
        for kwargs in (
            {"max_heartbeat_gap_seconds": 0},
            {"max_heartbeat_gap_seconds": True},
            {"max_heartbeat_gap_seconds": 3601},
            {"max_future_skew_seconds": -1},
            {"max_future_skew_seconds": 301},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                trace.reconstruct(self.paths, IDENTITY, as_of=AS_OF, **kwargs)

    def test_completed_operation_with_bounded_pulses_is_not_degraded(self):
        self.store("runner", [
            row("execution", "task", "started", "op.1", at="2026-12-12T15:00:00Z"),
            row("execution", "task", "heartbeat", "op.1", at="2026-12-12T15:01:00Z"),
            row("execution", "task", "heartbeat", "op.1", at="2026-12-12T15:02:00Z"),
            row("execution", "task", "heartbeat", "op.1", at="2026-12-12T15:03:00Z"),
            row("execution", "task", "completed", "op.1",
                at="2026-12-12T15:04:00Z", outcome="succeeded"),
        ])
        result = self.project()
        self.assertEqual(result["heartbeat_gap_sources"], [])
        self.assertEqual(result["stale_operation_sources"], [])


if __name__ == "__main__":
    unittest.main()
