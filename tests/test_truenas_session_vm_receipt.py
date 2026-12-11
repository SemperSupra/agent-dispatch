import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import truenas_session_vm_inventory as vm
from truenas_session_vm_receipt import reconcile, BINDINGS, CENSUS_BINDINGS, RECEIPT_ID
from truenas_session_state import CapsuleOutcome, decide_after_capsule


class VMReceiptTests(unittest.TestCase):
    def setUp(self):
        self.expected = {k: vm.digest(k) for k in BINDINGS}
        self.expected.update(version=vm.VERSION, capsule_id="fixture-vm", provider="fixture-provider", provider_probe="fixture-probe")
        self.receipt = {k: self.expected[k] for k in RECEIPT_ID}
        self.receipt.update(schema="truenas-capsule-execution/v1", verdict="SUPPORTED", mutating=True,
                            cleanup_required=True, executor_returncode=0, provider_returncode=0,
                            authority_satisfied=True, cleanup_satisfied=True, platform_healthy=True,
                            resource_guardrail_satisfied=True, provider_receipt={"classification": "SUPPORTED",
                            "oracleSatisfied": True, "native_cleanup": True, "reconcile_required": False,
                            "ambiguous_mutation": None, "detail": "not-retained"})
        self.witness = dict(self.expected, observed_monotonic_ns=30, authority_observed=True,
                            retirement_observed=True, platform_healthy=True, resource_guardrail_observed=True,
                            locked_before=True, read_only_effect=True, locked_after=True,
                            backing_bytes_unchanged=True, retained_identity_observed=True)
        self.samples = []
        for tick in (10, 20, 40):
            s = {k: self.expected[k] for k in CENSUS_BINDINGS}
            s.update(version=vm.VERSION, captured_monotonic_ns=tick, vm_count=0, vm_device_count=0,
                     pool_healthy=True, raw_rpc_retained=False,
                     pool_dataset_inventory_sha256=vm.digest("dataset"), pool_root_inventory_sha256=vm.digest("root"))
            self.samples.append(s)

    def run_case(self, receipt=None, witness=None, samples=None):
        return reconcile(self.expected, self.receipt if receipt is None else receipt,
                         *(self.samples if samples is None else samples), self.witness if witness is None else witness)

    def test_scoped_positive_is_not_native_admission(self):
        out = self.run_case()
        self.assertEqual(out["verdict"], "SUPPORTED")
        self.assertEqual(out["reason"], "fixture-evidence-complete")
        self.assertTrue(out["effect_verified"])
        self.assertFalse(out["native_launch_authorized"])
        self.assertFalse(out["product_acceptance_inferred"])
        self.assertNotIn("not-retained", str(out))

    def test_missing_expected_binding(self):
        for key in ("artifact_sha256", "manifest_sha256", "attempt_sha256", "provider_probe"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                expected = dict(self.expected)
                del expected[key]
                reconcile(expected, self.receipt, *self.samples, self.witness)

    def test_receipt_identity_and_contract(self):
        for key, value in (("capsule_id", "other"), ("provider", "other"), ("provider_probe", "other"),
                           ("manifest_sha256", vm.digest("other")), ("artifact_sha256", vm.digest("other")),
                           ("attempt_sha256", vm.digest("other")), ("mutating", False), ("cleanup_required", False)):
            with self.subTest(key=key):
                out = self.run_case(receipt=dict(self.receipt, **{key: value}))
                self.assertEqual(out["reason"], "receipt-binding-refused")
                self.assertFalse(out["authority_satisfied"])
                self.assertFalse(out["cleanup_satisfied"])

    def test_consistent_but_wrong_census_is_not_trusted(self):
        for key in CENSUS_BINDINGS:
            with self.subTest(key=key):
                wrong = [dict(s, **{key: vm.digest("foreign")}) for s in self.samples]
                self.assertEqual(self.run_case(samples=wrong)["reason"], "census-binding-refused")

    def test_witness_binding_and_time(self):
        for key, value in [(k, vm.digest("foreign")) for k in BINDINGS] + [
                ("capsule_id", "foreign"), ("provider_probe", "foreign"), ("version", "other"),
                ("observed_monotonic_ns", 20), ("observed_monotonic_ns", 41), ("observed_monotonic_ns", True)]:
            with self.subTest(key=key, value=value):
                self.assertEqual(self.run_case(witness=dict(self.witness, **{key: value}))["reason"],
                                 "independent-witness-unbound")

    def test_ambiguous_or_incomplete_terminal_result(self):
        for key, value in (("reconcile_required", True), ("reconcile_required", None), ("ambiguous_mutation", "unknown")):
            with self.subTest(key=key, value=value):
                r = copy.deepcopy(self.receipt)
                r["provider_receipt"][key] = value
                self.assertFalse(self.run_case(receipt=r)["cleanup_satisfied"])
                self.assertEqual(self.run_case(receipt=r)["reason"], "terminal-outcome-unproven")
        for key, value in (("executor_returncode", 1), ("executor_returncode", False), ("timed_out", True)):
            with self.subTest(key=key):
                self.assertEqual(self.run_case(receipt=dict(self.receipt, **{key: value}))["reason"], "terminal-outcome-unproven")

    def test_missing_effect_witness_does_not_promote_provider(self):
        for key in ("locked_before", "read_only_effect", "locked_after", "backing_bytes_unchanged", "retained_identity_observed"):
            with self.subTest(key=key):
                out = self.run_case(witness=dict(self.witness, **{key: None}))
                self.assertEqual(out["verdict"], "ORACLE_FAILURE")
                self.assertEqual(out["provider_verdict"], "SUPPORTED")
                self.assertFalse(out["effect_verified"])

    def test_separate_platform_cleanup_and_resource_witnesses(self):
        for key, field in (("authority_observed", "authority_satisfied"), ("retirement_observed", "cleanup_satisfied"),
                           ("platform_healthy", "platform_healthy"), ("resource_guardrail_observed", "resource_guardrail_satisfied")):
            with self.subTest(key=key):
                out = self.run_case(witness=dict(self.witness, **{key: False}))
                self.assertFalse(out[field])
                self.assertEqual(out["verdict"], "ORACLE_FAILURE")

    def test_census_residue_or_health_cannot_be_overridden(self):
        for key, value, field in (("vm_count", 1, "cleanup_satisfied"), ("vm_device_count", 1, "cleanup_satisfied"),
                                  ("pool_healthy", False, "platform_healthy")):
            with self.subTest(key=key):
                samples = copy.deepcopy(self.samples)
                samples[-1][key] = value
                out = self.run_case(samples=samples)
                self.assertFalse(out[field])
                self.assertEqual(out["verdict"], "ORACLE_FAILURE")

    def test_provider_failure_preserved_despite_clean_inventory(self):
        r = copy.deepcopy(self.receipt)
        r.update(verdict="ORACLE_FAILURE", provider_returncode=1)
        r["provider_receipt"].update(classification="ORACLE_FAILURE", oracleSatisfied=False)
        out = self.run_case(receipt=r)
        self.assertEqual(out["verdict"], "ORACLE_FAILURE")
        self.assertTrue(out["cleanup_satisfied"])
        self.assertTrue(out["platform_healthy"])

    def test_contradictory_provider_success_stops(self):
        for key, value in (("provider_returncode", 1), ("provider_returncode", True), ("verdict", "NOT_EXECUTED")):
            with self.subTest(key=key):
                out = self.run_case(receipt=dict(self.receipt, **{key: value}))
                self.assertEqual(out["verdict"], "HARNESS_FAILURE")
                self.assertFalse(out["cleanup_satisfied"])
                self.assertFalse(out["platform_healthy"])


    def decision(self, result):
        keys = ("cleanup_satisfied", "platform_healthy", "authority_satisfied", "resource_guardrail_satisfied")
        return decide_after_capsule(CapsuleOutcome(self.expected["capsule_id"], result["verdict"],
                                                  True, True, **{k: result[k] for k in keys}))

    def test_retained_storage_safety_required_for_cleanup(self):
        for key in ("locked_after", "backing_bytes_unchanged", "retained_identity_observed"):
            for value in (None, False, "true"):
                with self.subTest(key=key, value=value):
                    out = self.run_case(witness=dict(self.witness, **{key: value}))
                    self.assertFalse(out["cleanup_satisfied"])
                    self.assertEqual(out["verdict"], "ORACLE_FAILURE")
                    self.assertFalse(self.decision(out).continue_mutation)
                    self.assertEqual(self.decision(out).session_classification, "SESSION_CONTAMINATED")

    def test_failure_with_safe_final_storage_remains_failure(self):
        r = copy.deepcopy(self.receipt)
        r.update(verdict="ORACLE_FAILURE", provider_returncode=1)
        r["provider_receipt"].update(classification="ORACLE_FAILURE", oracleSatisfied=False)
        out = self.run_case(receipt=r, witness=dict(self.witness, read_only_effect=None))
        self.assertEqual(out["verdict"], "ORACLE_FAILURE")
        self.assertFalse(out["effect_verified"])
        self.assertTrue(out["cleanup_satisfied"])
        self.assertTrue(self.decision(out).continue_mutation)
        self.assertFalse(out["native_launch_authorized"])
        for key in ("locked_after", "backing_bytes_unchanged", "retained_identity_observed"):
            with self.subTest(key=key):
                out = self.run_case(receipt=r, witness=dict(self.witness, **{key: None}))
                self.assertEqual(out["provider_verdict"], "ORACLE_FAILURE")
                self.assertFalse(self.decision(out).continue_mutation)

    def test_failure_oracle_contradiction_or_absence_stops(self):
        for value in (True, None, "false"):
            with self.subTest(value=value):
                r = copy.deepcopy(self.receipt)
                r.update(verdict="ORACLE_FAILURE", provider_returncode=1)
                r["provider_receipt"].update(classification="ORACLE_FAILURE", oracleSatisfied=value)
                out = self.run_case(receipt=r)
                self.assertEqual(out["provider_verdict"], "ORACLE_FAILURE")
                self.assertEqual(out["verdict"], "HARNESS_FAILURE")
                self.assertFalse(out["effect_verified"])
                self.assertFalse(self.decision(out).continue_mutation)

    def test_attempt_and_artifact_binding_missing_or_changed(self):
        for key in ("attempt_sha256", "artifact_sha256"):
            for value in (None, vm.digest("foreign")):
                with self.subTest(key=key, value=value):
                    r = dict(self.receipt, **{key: value})
                    out = self.run_case(receipt=r)
                    self.assertEqual(out["reason"], "receipt-binding-refused")
                    self.assertFalse(self.decision(out).continue_mutation)
                    out = self.run_case(witness=dict(self.witness, **{key: value}))
                    self.assertEqual(out["reason"], "independent-witness-unbound")
                    self.assertFalse(self.decision(out).continue_mutation)

    def test_provider_signal_is_not_terminal_evidence(self):
        out = self.run_case(receipt=dict(self.receipt, provider_returncode=-9))
        self.assertEqual(out["reason"], "terminal-outcome-unproven")
        self.assertFalse(self.decision(out).continue_mutation)

if __name__ == "__main__":
    unittest.main()
