"""Synthetic public passive runner-template probes; never infer T8 admission."""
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
probe = load_module("runner_runtime_template_probe", "runner_runtime_template_probe.py")


def receipt(system="Linux", arch="x86_64", schema=None):
    return {"schema": probe.census.SCHEMA if schema is None else schema,
            "runner": {"system": system, "architecture": arch}}


class RunnerRuntimeTemplatePassiveProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = contract.load(ROOT / "config" / "runner-runtime-templates.json")

    def test_linux_x64_agreement_is_inconclusive_not_admitted(self):
        result = probe.evaluate_passive(self.doc, "synthetic-linux-x64-vm", receipt())
        self.assertTrue(result["passive_platform_arch_match"])
        self.assertEqual(result["classification"], "INCONCLUSIVE")
        self.assertTrue(result["t2_passive_observation_complete"])
        self.assertFalse(result["oracleSatisfied"])
        self.assertFalse(result["t3_primitive_oracles_claimed"])
        self.assertFalse(result["t4_representative_workloads_claimed"])
        self.assertFalse(result["placement_admitted"])

    def test_cross_architecture_mismatch_is_negative(self):
        result = probe.evaluate_passive(self.doc, "synthetic-windows-arm64", receipt("Windows", "AMD64"))
        self.assertFalse(result["passive_platform_arch_match"])
        self.assertEqual(result["classification"], "NEGATIVE_OBSERVATION")
        self.assertFalse(result["placement_admitted"])

    def test_enhanced_candidate_resolves_only_through_first_compatible_base(self):
        result = probe.evaluate_passive(self.doc, "synthetic-enhanced-linux-x64", receipt())
        self.assertEqual(result["candidate_classification"], "SOVEREIGN_ENHANCED")
        self.assertEqual(result["compatible_base"], "synthetic-linux-x64-vm")
        self.assertEqual(result["reference"], "ubuntu-24.04")
        self.assertIn("primitive:fictional-extra-capability", result["required_local_oracles"])
        self.assertFalse(result["placement_admitted"])

    def test_nonstandard_platform_name_normalizes_to_linux(self):
        result = probe.evaluate_passive(self.doc, "synthetic-linux-slim-x64", receipt("LINUX", "amd64"))
        self.assertEqual(result["observed"]["platform"], "linux")
        self.assertEqual(result["observed"]["architecture"], "x64")
        self.assertTrue(result["passive_platform_arch_match"])

    def test_wrong_census_schema_cannot_earn_passive_rung(self):
        result = probe.evaluate_passive(self.doc, "synthetic-linux-x64-vm", receipt(schema="foreign.census/v1"))
        self.assertFalse(result["t2_passive_observation_complete"])
        self.assertFalse(result["placement_admitted"])
        self.assertFalse(result["oracleSatisfied"])

    def test_unknown_candidate_fails_closed(self):
        with self.assertRaises(probe.ProbeError):
            probe.evaluate_passive(self.doc, "synthetic-not-listed", receipt())


if __name__ == "__main__":
    unittest.main()
