#!/usr/bin/env python3
import copy
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_gate as hot
from truenas_session_hot_native_pair import minimize_capsule_row
import truenas_session_hot_observer as obs
import truenas_session_runner as runner
import truenas_session_manifest as manifest_mod
from test_truenas_session_runner import capsule, manifest


class GateTests(unittest.TestCase):
    def setUp(self):
        self.floors = dict(host_memory_bytes=100, host_storage_bytes=100,
                           guest_memory_bytes=100, guest_storage_bytes=100)
        self.providers = json.loads((ROOT / "config/truenas-capsule-providers.json").read_text())["providers"]
        self.caps = []
        for pid, spec in hot.SPECS.items():
            cap = capsule(pid + "-hot", pid, 18080 if pid == "litellm-t6" else 18081)
            cap["namespace"] = spec["app"]
            self.caps.append(cap)
        self.doc = manifest(self.caps)
        self.baseline = self.snapshot(1)
        self.events = []
        self.pending = iter([self.snapshot(2), self.snapshot(3), self.snapshot(4), self.snapshot(5)])

    def snapshot(self, tick):
        observation = {"schema": obs.SCHEMA, "version": "TrueNAS-" + obs.VERSION,
                       "guest_identity_sha256": "a" * 64, "boot_identity_sha256": "b" * 64,
                       "pool_identity_sha256": "c" * 64, "captured_monotonic_ns": tick,
                       "pool_healthy": True, "apps_healthy": True, "app_count": 0,
                       "app_inventory_sha256": "d" * 64, "pool_dataset_count": 2,
                       "pool_dataset_inventory_sha256": "e" * 64, "pool_root_entry_count": 1,
                       "pool_root_inventory_sha256": "f" * 64, "owned_dataset_absent": True,
                       "owned_root_entry_absent": True, "guest_installed_memory_bytes": 8192,
                       "guest_available_storage_bytes": 1000}
        host = {"schema": "truenas-hot-effective-resource-sample/v1", "cgroup_hierarchy_observed": True,
                "qemu_cgroup_placement_proven": True, "native_guest_running_observed": True,
                "effective_available_memory_bytes": 1000, "state_filesystem_free_bytes": 1000}
        memory = {"schema": "truenas-hot-guest-memory-projection/v1", "event_transport_identity_bound": True,
                  "post_subscription_event_observed": True, "subscription_unsubscribe_acknowledged": True,
                  "guest_identity_sha256": "a" * 64, "boot_identity_sha256": "b" * 64,
                  "guest_installed_memory_bytes": 8192, "guest_available_memory_bytes": 1000}
        return dict(observation=observation, host=host, guest_memory=memory)

    def capture(self):
        self.events.append("observe")
        return next(self.pending)

    def gate(self):
        return hot.HotPairGate(expected_manifest_sha256=self.doc["manifest_sha256"],
                               baseline=self.baseline, capture=self.capture,
                               floors=self.floors, deadline=600, clock=lambda: 0)

    def fake_execute(self, executable, cap, provider, sha, context, receipt, *, timeout_seconds):
        self.events.append(cap["provider"])
        self.assertGreater(timeout_seconds, 0)
        row = runner.not_executed_receipt(cap, provider, sha, "synthetic terminal result")
        row.update(verdict="SUPPORTED", executor_returncode=0)
        return row

    def run_pair(self, execute=None):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            p = root / "manifest.json"
            p.write_text(json.dumps(self.doc), encoding="utf-8")
            with mock.patch.object(runner, "execute_capsule", side_effect=execute or self.fake_execute):
                return runner.run_session(p, ROOT / "config/truenas-rdte-targets.json",
                                          ROOT / "config/truenas-capsule-providers.json",
                                          root / "unused-executor", root / "unused-context",
                                          root / "receipts", capsule_gate=self.gate())

    def test_existing_runner_enforces_before_after_each_capsule(self):
        result = self.run_pair()
        self.assertEqual(self.events, ["observe", "litellm-t6", "observe",
                                      "observe", "wow-sidecar-t6", "observe"])
        self.assertEqual(result["classification"], "SESSION_CLEAN")
        self.assertEqual([x["verdict"] for x in result["capsules"]], ["SUPPORTED", "SUPPORTED"])
        self.assertFalse(result["product_acceptance_inferred"])
        self.assertFalse(result["capsules"][0]["gate_post"]["sample_age_proven"])
        self.assertEqual([x["diagnostic_code"] for x in result["capsules"]], ["COMPLETE", "COMPLETE"])

    def test_preexisting_residue_refuses_before_mutation(self):
        before = self.snapshot(2)
        before["observation"]["app_count"] = 1
        self.pending = iter([before])
        result = self.run_pair()
        self.assertEqual(self.events, ["observe"])
        self.assertEqual(result["classification"], "SESSION_CONTAMINATED")
        self.assertEqual([x["verdict"] for x in result["capsules"]], ["NOT_EXECUTED", "NOT_EXECUTED"])

    def test_unproven_effective_resource_refuses_before_mutation(self):
        before = self.snapshot(2)
        before["host"]["qemu_cgroup_placement_proven"] = False
        self.pending = iter([before])
        result = self.run_pair()
        self.assertEqual(self.events, ["observe"])
        self.assertEqual(result["classification"], "RESOURCE_GUARDRAIL")
        self.assertEqual([x["diagnostic_code"] for x in result["capsules"]],
                         ["PRE_WITNESS_REFUSED", "UPSTREAM_SESSION_STOP"])

    def test_post_residue_stops_successor_without_masking_provider_result(self):
        after = self.snapshot(3)
        after["observation"]["owned_dataset_absent"] = False
        self.pending = iter([self.snapshot(2), after])
        result = self.run_pair()
        self.assertEqual(self.events, ["observe", "litellm-t6", "observe"])
        self.assertEqual(result["classification"], "SESSION_CONTAMINATED")
        first, second = result["capsules"]
        self.assertEqual(first["provider_verdict"], "SUPPORTED")
        self.assertEqual(first["verdict"], "ORACLE_FAILURE")
        self.assertEqual(second["verdict"], "NOT_EXECUTED")
        self.assertEqual(first["diagnostic_code"], "POST_WITNESS_REFUSED")
        self.assertEqual(second["diagnostic_code"], "UPSTREAM_SESSION_STOP")

    def test_clean_terminal_product_failure_allows_independent_successor(self):
        def execute(*args, **kwargs):
            row = self.fake_execute(*args, **kwargs)
            if row["provider"] == "litellm-t6":
                row["verdict"] = "ORACLE_FAILURE"
            return row
        result = self.run_pair(execute)
        self.assertEqual([x["verdict"] for x in result["capsules"]], ["ORACLE_FAILURE", "SUPPORTED"])
        self.assertEqual(result["classification"], "SESSION_CLEAN")
        self.assertEqual(result["capsules"][0]["diagnostic_code"], "PROVIDER_VERDICT_NOT_SUPPORTED")

    def test_ambiguous_provider_failure_is_not_reconciled_by_inventory_only(self):
        def execute(*args, **kwargs):
            row = self.fake_execute(*args, **kwargs)
            row["executor_returncode"] = 2
            return row
        result = self.run_pair(execute)
        self.assertEqual(result["capsules"][0]["verdict"], "HARNESS_FAILURE")
        self.assertEqual(result["capsules"][1]["verdict"], "NOT_EXECUTED")
        self.assertEqual(result["capsules"][0]["diagnostic_code"], "PROVIDER_COMPLETION_UNCERTAIN")

    def test_stale_successor_pre_observation_refuses_reuse(self):
        self.pending = iter([self.snapshot(2), self.snapshot(3), self.snapshot(2)])
        result = self.run_pair()
        self.assertEqual(self.events, ["observe", "litellm-t6", "observe", "observe"])
        self.assertEqual(result["capsules"][1]["verdict"], "NOT_EXECUTED")
        self.assertEqual(result["capsules"][1]["diagnostic_code"], "PRE_OBSERVATION_UNAVAILABLE")

    def test_missing_post_witness_stops(self):
        self.pending = iter([self.snapshot(2)])
        result = self.run_pair()
        self.assertEqual(result["capsules"][0]["verdict"], "HARNESS_FAILURE")
        self.assertEqual(result["capsules"][1]["verdict"], "NOT_EXECUTED")
        self.assertEqual(result["capsules"][0]["diagnostic_code"], "POST_OBSERVATION_UNAVAILABLE")

    def test_public_projection_retains_codes_not_raw_failure_material(self):
        for code in hot.DIAGNOSTIC_CODES:
            projected = minimize_capsule_row({"diagnostic_code": code, "reason": "synthetic-secret",
                                               "provider_receipt": {"detail": "synthetic-secret"},
                                               "provider_returncode": 2})
            self.assertEqual(projected["diagnostic_code"], code)
            self.assertEqual(projected["provider_returncode"], 2)
            self.assertNotIn("synthetic-secret", json.dumps(projected))
        for value in ("synthetic-secret", ["COMPLETE"], None):
            projected = minimize_capsule_row({"diagnostic_code": value, "provider_returncode": True})
            self.assertEqual(projected["diagnostic_code"], "UNCLASSIFIED")
            self.assertIsNone(projected["provider_returncode"])

    def test_reserve_refusal_retains_stage(self):
        gate = self.gate()
        gate.clock = lambda: 590
        provider = next(p for p in self.providers if p["id"] == self.caps[0]["provider"])
        result = gate(pathlib.Path("unused"), self.caps[0], provider, self.doc["manifest_sha256"],
                      pathlib.Path("unused"), pathlib.Path("unused"))
        self.assertEqual(result["verdict"], "NOT_EXECUTED")
        self.assertEqual(result["diagnostic_code"], "CAMPAIGN_RESERVE")
        self.assertEqual(self.events, [])


if __name__ == "__main__":
    unittest.main()
