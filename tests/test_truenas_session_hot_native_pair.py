#!/usr/bin/env python3
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_native_pair as pair
import truenas_session_runner as runner
from truenas_session_manifest import SessionError


def predecessor():
    retired = dict(ok=True, peer_verified=True, quit_acknowledged=True,
                   process_exited=True, socket_absent=True)
    return {
        "schema": "truenas-hot-native-direct-run/v1",
        "request_id": "tn-hot-native-observe-20261211-001",
        "run_id": "48745329679", "attempt": 1, "harness_exit": 0,
        "runtime": "stock", "product_capsules_executed": False,
        "installer-retire": dict(retired), "installed-retire": dict(retired),
        "harness": {
            "classification": "SUPPORTED", "oracleSatisfied": True,
            "phase": "hot-native-observation",
            "target": {"version": pair.VERSION, "rung": "T5"},
            "oracles": {k: True for k in ("vendor_iso_digest", "installed_middleware_authenticated",
                          "data_pool_created", "apps_runtime_exercised", "app_lifecycle_exercised")},
            "hot_native_host_observation": {
                "qmp_peer_verified": True, "kvm_enabled": True, "qemu_cgroup_placement_proven": True,
                "runtime_executable_sha256": "a" * 64,
                "effective_available_memory_bytes": 4 * 2**30, "state_filesystem_free_bytes": 10 * 2**30},
            "hot_native_guest_observation": {
                "classification": "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED",
                "after": {"guest_available_storage_bytes": 2 * 2**30},
                "memory": {"guest_available_memory_bytes": 3 * 2**30, "event_transport_identity_bound": True, "post_subscription_event_observed": True,
                           "subscription_unsubscribe_acknowledged": True}}
        }
    }


class NativePairTests(unittest.TestCase):
    def test_exact_predecessor_requires_all_terminal_witnesses(self):
        self.assertEqual(pair.validate_predecessor(predecessor())["runtime_executable_sha256"], "a" * 64)

    def test_workflow_success_without_native_result_refused(self):
        r = predecessor()
        r["harness"]["oracleSatisfied"] = False
        with self.assertRaisesRegex(SessionError, "not qualified"):
            pair.validate_predecessor(r)

    def test_wrong_occurrence_and_forced_retirement_refused(self):
        r = predecessor()
        r["attempt"] = 2
        with self.assertRaisesRegex(SessionError, "identity"):
            pair.validate_predecessor(r)
        r = predecessor()
        r["installed-retire"]["forced_retirement"] = True
        with self.assertRaisesRegex(SessionError, "retirement"):
            pair.validate_predecessor(r)

    def test_missing_telemetry_refused(self):
        r = predecessor()
        r["harness"]["hot_native_guest_observation"]["memory"]["post_subscription_event_observed"] = False
        with self.assertRaisesRegex(SessionError, "witnesses"):
            pair.validate_predecessor(r)

    def test_missing_substrate_witness_refused(self):
        r = predecessor()
        r["harness"]["oracles"]["app_lifecycle_exercised"] = False
        with self.assertRaisesRegex(SessionError, "substrate"):
            pair.validate_predecessor(r)

    def test_held_policy_refuses_before_artifact_read(self):
        with tempfile.TemporaryDirectory() as td:
            policy = pathlib.Path(td) / "policy.json"
            policy.write_text(json.dumps({"schema": "truenas-hot-native-pair-admission/v1", "state": "HELD"}))
            with mock.patch.object(pair, "verify_pair") as verify:
                with self.assertRaisesRegex(SessionError, "remains held"):
                    pair.admission_check(*([pathlib.Path("absent")] * 4), policy_path=policy)
                verify.assert_not_called()

    def test_held_shell_path_refuses_before_state_allocation(self):
        with tempfile.TemporaryDirectory() as td:
            state = pathlib.Path(td) / "absent-state"
            out = pathlib.Path(td) / "absent-receipt.json"
            cp = subprocess.run(["bash", str(ROOT / "scripts/gha_kvm_truenas_rdte.sh"),
                "--out", str(out), "--state-dir", str(state), "--target-version", pair.VERSION,
                "--rung", "t6", "--qemu-runtime", "stock", "--t6-product", "litellm",
                "--foundry-control-dir", "unused-lite",
                "--foundry-commit", "4ba12f4a870f9af8a667056f1e2cc32f80f8e2ba",
                "--hot-pair-plan", "unused-plan", "--hot-pair-wow-control", "unused-wow",
                "--hot-pair-predecessor", "unused-predecessor"],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(cp.returncode, 2)
            self.assertIn("not admitted", cp.stderr)
            self.assertFalse(state.exists())
            self.assertFalse(out.exists())

    def test_reviewed_policy_binds_report_bytes_and_exact_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            report = root / "report.json"
            report.write_text(json.dumps(predecessor()))
            _, sha = pair.read_object(report)
            policy = root / "policy.json"
            policy.write_text(json.dumps({
                "schema": "truenas-hot-native-pair-admission/v1", "state": "ADMITTED",
                "request_id": "tn-hot-pair-20261211-001", "manifest_sha256": pair.MANIFEST_SHA,
                "floors": pair.FLOORS, "predecessor_report_sha256": sha}))
            plan = {"manifest": {"manifest_sha256": pair.MANIFEST_SHA}}
            with mock.patch.object(pair, "read_plan", return_value=plan), mock.patch.object(pair, "verify_pair", return_value=plan):
                result, runtime = pair.admission_check(report, root, root, root, policy_path=policy)
                self.assertEqual(result, plan)
                self.assertEqual(runtime, "a" * 64)
                report.write_text(report.read_text() + "\n")
                with self.assertRaisesRegex(SessionError, "digest mismatch"):
                    pair.admission_check(report, root, root, root, policy_path=policy)

    def test_native_integration_uses_existing_runner_and_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            selection = root / "selection.json"
            selection.write_text(json.dumps({"profile": "stock", "executable_sha256": "a"*64}))
            args = mock.Mock(selection=selection, deadline=time.monotonic()+500,
                             state=root/"state", tls=False, port=18080, lite_host_port=18081,
                             litellm_control=root/"lite", wow_control=root/"wow",
                             qmp_session=root/"qmp", password_file=root/"pw")
            plan = {"manifest": {"manifest_sha256": pair.MANIFEST_SHA}}
            host = {"runtime_executable_sha256": "a"*64, "forwarding_verified": True}
            guest = {"classification": "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED", "memory": {},
                     "after": {"captured_monotonic_ns": 10}}
            simulated = {"classification": "SESSION_CLEAN", "session_clean": True, "capsules": [
                         {"capsule_id": "one", "verdict": "SUPPORTED"},
                         {"capsule_id": "two", "verdict": "SUPPORTED"}]}
            with mock.patch.object(pair, "bind_context", return_value={}), mock.patch.object(pair, "verify_pair", return_value=plan), mock.patch.object(pair, "checked_json", side_effect=[host, guest]), mock.patch.object(pair.runner, "run_session", return_value=simulated) as execute:
                result = pair.run_pair(args, plan, "a"*64)
            self.assertTrue(result["both_supported"])
            self.assertFalse(result["product_acceptance_inferred"])
            self.assertEqual(execute.call_args.args[3], pair.EXECUTOR)
            self.assertEqual(execute.call_args.kwargs["capsule_gate"].reserve_seconds, 180)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux runner process group")
    def test_timed_executor_does_not_leave_ordinary_provider_child_running(self):
        with tempfile.TemporaryDirectory() as td:
            marker = pathlib.Path(td) / "late-marker"
            child = "import time,pathlib,sys; time.sleep(1.0); pathlib.Path(sys.argv[1]).write_text('late')"
            parent = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2]]); time.sleep(10)"
            with self.assertRaises(subprocess.TimeoutExpired):
                runner.run_executor([sys.executable, "-c", parent, child, str(marker)], 0.3)
            time.sleep(1.1)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
