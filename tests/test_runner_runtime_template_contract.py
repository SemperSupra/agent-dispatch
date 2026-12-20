"""Public-safe runner-template v1 schema, nonadmission and inheritance controls."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "runner_runtime_template_contract", ROOT / "scripts" / "runner_runtime_template_contract.py"
)
assert SPEC and SPEC.loader
contract = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = contract
SPEC.loader.exec_module(contract)

CATALOG = ROOT / "config" / "runner-runtime-templates.json"


class RunnerRuntimeTemplateContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = contract.load(CATALOG)

    def test_exact_v1_and_public_owner_review_gate(self):
        self.assertEqual(self.doc["schema"], contract.SCHEMA)
        self.assertEqual(self.doc["authority"], "owner-review-required")
        self.assertTrue(self.doc["reference_authority"].startswith("public-"))
        with self.assertRaises(contract.ContractError):
            amended = copy.deepcopy(self.doc)
            amended["authority"] = "unreviewed-owner"
            contract.validate(amended)

    def test_all_ten_public_gha_reference_classes_preserved(self):
        refs = self.doc["gha_reference_classes"]
        self.assertEqual(set(refs), contract.REQUIRED_GHA_CLASSES)
        self.assertEqual(len(refs), 10)
        self.assertEqual(refs["ubuntu-24.04"]["architecture"], "x64")
        self.assertEqual(refs["ubuntu-24.04-arm"]["architecture"], "arm64")
        self.assertTrue(refs["ubuntu-24.04"]["required_predicates"])

    def test_all_catalog_candidates_are_fictional_and_unadmitted(self):
        rows = self.doc["sovereign_template_candidates"]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(name.startswith("synthetic-") for name in rows))
        self.assertTrue(all(row["status"] == "DISCOVERY" for row in rows.values()))
        self.assertTrue(all(row["host_class"].startswith("fictional-") for row in rows.values()))
        self.assertFalse(any(row.get("release_admitted") is True for row in rows.values()))

    def test_public_validator_denies_nonfictional_or_promoted_candidate(self):
        for status in ("OPEN", "CANDIDATE", "QUALIFIED", "ADMITTED"):
            with self.subTest(status=status):
                doc = copy.deepcopy(self.doc)
                doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"]["status"] = status
                with self.assertRaisesRegex(contract.ContractError, "must remain DISCOVERY"):
                    contract.validate(doc)
        for modification, reason in (
            (lambda d: d["sovereign_template_candidates"].update(
                {"unreviewed-target": d["sovereign_template_candidates"].pop("synthetic-linux-x64-vm")}),
             "synthetic candidate"),
            (lambda d: d["sovereign_template_candidates"]["synthetic-linux-x64-vm"].update(
                host_class="unreviewed-host"),
             "must be fictional"),
            (lambda d: d["sovereign_template_candidates"].update(
                {"synthetic-linux-x64-vm": []}),
             "synthetic candidate"),
        ):
            with self.subTest(reason=reason):
                doc = copy.deepcopy(self.doc)
                modification(doc)
                with self.assertRaisesRegex(contract.ContractError, reason):
                    contract.validate(doc)

    def test_public_catalog_excludes_private_coordinates(self):
        text = CATALOG.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+-private", text, re.I))
        self.assertIsNone(re.search(r"\b(?:192\.168\.|10\.\d+\.|172\.(?:1[6-9]|2\d|3[01])\.)\d+\.\d+\b", text))
        # Control the detector itself with computed, fictional RFC1918 addresses.
        private_lan = re.compile(r"\b(?:192\.168\.|10\.\d+\.|172\.(?:1[6-9]|2\d|3[01])\.)\d+\.\d+\b")
        for parts in (("192", "168", "254", "254"),
                      ("10", "254", "254", "254"),
                      ("172", "31", "254", "254")):
            with self.subTest(prefix=parts[0]):
                self.assertIsNotNone(private_lan.search(".".join(parts)))
        self.assertIsNone(private_lan.search(".".join(("203", "0", "113", "10"))))
        self.assertNotIn("owner-private-repository", text)

    def test_policy_requires_real_evidence_before_placement(self):
        p = self.doc["policy"]
        for key in ("gha_reference_is_compatibility_contract_not_hardware_clone",
                    "passive_census_is_not_admission",
                    "performance_observation_is_not_functional_support",
                    "cross_architecture_inheritance_prohibited",
                    "cross_provider_runtime_inheritance_prohibited",
                    "representative_workload_oracle_required_for_placement",
                    "sovereign_enhancement_requires_independent_oracle"):
            with self.subTest(key=key):
                self.assertIs(p[key], True)
                doc = copy.deepcopy(self.doc)
                doc["policy"][key] = False
                with self.assertRaises(contract.ContractError):
                    contract.validate(doc)

    def test_linux_vm_example_preserves_compatibility_not_host_identity(self):
        row = self.doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"]
        self.assertEqual(row["classification"], "GHA_COMPATIBLE_DELTA")
        self.assertEqual(row["reference"], "ubuntu-24.04")
        self.assertEqual(row["materialization_candidates"], ["synthetic-virtual-machine"])
        self.assertIn("Synthetic example only", row["claim_boundary"])

    def test_slim_contract_is_not_full_vm_parity(self):
        row = self.doc["sovereign_template_candidates"]["synthetic-linux-slim-x64"]
        self.assertEqual(row["reference"], "ubuntu-slim")
        self.assertIn("container", row["claim_boundary"])
        self.assertNotEqual(row["materialization_candidates"],
                            self.doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"]["materialization_candidates"])

    def test_enhancement_requires_a_compatible_base_and_separate_oracle(self):
        row = self.doc["sovereign_template_candidates"]["synthetic-enhanced-linux-x64"]
        self.assertEqual(row["classification"], "SOVEREIGN_ENHANCED")
        self.assertEqual(row["compatible_base"], "synthetic-linux-x64-vm")
        self.assertNotIn("reference", row)
        self.assertIn("synthetic:disposable-extra-capability", row["enhancements"])
        self.assertTrue(row["required_local_oracles"])
        self.assertNotEqual(row["status"], "ADMITTED")

    def test_enhanced_on_enhanced_inheritance_is_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["sovereign_template_candidates"]["synthetic-enhanced-linux-x64"]["compatible_base"] = "synthetic-enhanced-linux-x64"
        with self.assertRaisesRegex(contract.ContractError, "enhanced-on-enhanced"):
            contract.validate(doc)

    def test_missing_reference_is_denied(self):
        doc = copy.deepcopy(self.doc)
        doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"]["reference"] = "unknown-public-reference"
        with self.assertRaisesRegex(contract.ContractError, "unknown GHA reference"):
            contract.validate(doc)

    def test_unknown_status_and_empty_oracles_denied(self):
        for key, value in (("status", "OWNER_ACCEPTED"), ("required_local_oracles", [])):
            with self.subTest(key=key):
                doc = copy.deepcopy(self.doc)
                doc["sovereign_template_candidates"]["synthetic-linux-x64-vm"][key] = value
                with self.assertRaises(contract.ContractError):
                    contract.validate(doc)

    def test_runner_agent_public_artifact_matrix_remains_pinned(self):
        agent = self.doc["runner_agent_reference"]
        self.assertEqual(agent["version"], "2.337.0")
        self.assertEqual(agent["observed_hosted_agent_version"], "2.337.0")
        self.assertEqual(set(agent["assets"]), {
            "linux-x64", "linux-arm64", "macos-x64", "macos-arm64",
            "windows-x64", "windows-arm64"})
        for asset in agent["assets"].values():
            self.assertRegex(asset["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(agent["linux_x64_oci"]["image"], "ghcr.io/actions/actions-runner:2.337.0")

    def test_acceptance_ladder_still_requires_all_nine_gates(self):
        self.assertEqual(list(self.doc["acceptance_rungs"]), [f"T{i}" for i in range(9)])
        self.assertIn("admit", self.doc["acceptance_rungs"]["T8"].lower())


if __name__ == "__main__":
    unittest.main()
