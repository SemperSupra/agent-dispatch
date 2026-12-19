"""Synthetic public T2-T4 runner-template plan; NO placement or host admissions."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


contract = load_module("runner_runtime_template_contract", "runner_runtime_template_contract.py")
planner = load_module("runner_runtime_template_plan", "runner_runtime_template_plan.py")


class RunnerRuntimeTemplatePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = contract.load(ROOT / "config" / "runner-runtime-templates.json")

    def test_linux_example_uses_public_oracle_contract_not_host_profile(self):
        plan = planner.build_plan(self.doc, "synthetic-linux-x64-vm")
        predicates = {step["predicate"] for step in plan["steps"]}
        self.assertIn("primitive:docker-container-bind", predicates)
        self.assertIn("primitive:kvm-vcpu-sudo", predicates)
        self.assertIn("workload:agent-dispatch-contract-native", predicates)
        self.assertIn("workload:agent-dispatch-contract-docker", predicates)
        self.assertIn("workload:android-api35-emulator-setup-boot", predicates)
        self.assertEqual(plan["external_oracles_required"], [])
        self.assertEqual(plan["runner_agent_version"], "2.337.0")
        self.assertTrue(plan["t5_lifecycle_required"])
        self.assertTrue(plan["t6_garm_runner_required"])
        self.assertFalse(plan["t7_enhancement_required"])
        self.assertFalse(plan["t8_placement_admission"])

    def test_slim_example_uses_slim_reference_without_vm_inheritance(self):
        plan = planner.build_plan(self.doc, "synthetic-linux-slim-x64")
        self.assertEqual(plan["gha_reference"], "ubuntu-slim")
        self.assertEqual(plan["compatible_base"], "synthetic-linux-slim-x64")
        predicates = {x["predicate"] for x in plan["steps"]}
        self.assertNotIn("primitive:kvm-vcpu-sudo", predicates)
        self.assertIn("workload:agent-dispatch-contract-native", predicates)
        self.assertFalse(plan["t8_placement_admission"])

    def test_enhanced_example_requires_independent_t7_evidence(self):
        plan = planner.build_plan(self.doc, "synthetic-enhanced-linux-x64")
        self.assertEqual(plan["classification"], "SOVEREIGN_ENHANCED")
        self.assertEqual(plan["compatible_base"], "synthetic-linux-x64-vm")
        self.assertEqual(plan["gha_reference"], "ubuntu-24.04")
        self.assertTrue(plan["t7_enhancement_required"])
        self.assertFalse(plan["t8_placement_admission"])

    def test_windows_arm_external_predicates_are_not_silently_satisfied(self):
        plan = planner.build_plan(self.doc, "synthetic-windows-arm64")
        self.assertEqual(plan["gha_reference"], "windows-11-arm")
        self.assertGreaterEqual(len(plan["external_oracles_required"]), 3)
        self.assertTrue(all(x.startswith("primitive:") for x in plan["external_oracles_required"]))
        self.assertTrue(all(x["admission_effect"] == "none" for x in plan["steps"]))
        self.assertFalse(plan["t8_placement_admission"])

    def test_plan_cannot_be_promoted_from_candidate_label_alone(self):
        doc = contract.load(ROOT / "config" / "runner-runtime-templates.json")
        doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"]["status"] = "QUALIFIED"
        result = planner.build_plan(doc, "synthetic-linux-x64-vm")
        self.assertFalse(result["t8_placement_admission"])
        self.assertIn("separate reducer", result["claim_boundary"])

    def test_unknown_candidate_denied(self):
        with self.assertRaises(planner.PlanError):
            planner.build_plan(self.doc, "synthetic-nonexistent")

    def test_runner_agent_public_script_preserves_readonly_sandbox(self):
        source = (ROOT / "scripts" / "runner_runtime_agent_contract.py").read_text(encoding="utf-8")
        self.assertIn('"--network","none"', source)
        self.assertIn('"--read-only"', source)
        self.assertIn("type=bind,src=", source)
        self.assertIn("dst=/src,readonly", source)
        self.assertIn("tests/test_sealed_public_execution.py", source)


if __name__ == "__main__":
    unittest.main()
