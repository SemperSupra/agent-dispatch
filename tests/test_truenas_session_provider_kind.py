"""Offline provider/workload contract controls; no executor or native guest."""
import copy
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_manifest as mod


class ProviderKindTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = pathlib.Path(self.scratch.name)
        self.registry = json.loads((ROOT / "config/truenas-capsule-providers.json").read_text())
        self.target = self.write("targets.json", {"schema": "gha-kvm-truenas-targets/v1",
            "targets": [{"version": "25.10.7"}, {"version": "26.0.0-BETA.3"}]})

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def manifest(self, provider, kind):
        return {"schema": mod.SCHEMA, "session_id": "fixture-kind-contract",
            "version": "25.10.7", "authority": {"repository": "fixture/control", "issue": 1},
            "budget": {"guest_memory_mib": 8192, "download_mib": 512, "timeout_minutes": 10},
            "pool": {"name": "rdtepool", "data_disks": 2}, "capsules": [{
                "schema": mod.CAPSULE_SCHEMA, "id": "fixture-capsule", "kind": kind,
                "provider": provider, "authority": {"repository": "fixture/control", "issue": 1},
                "exact": {"artifact": "generated-control"}, "namespace": "rdte-fixture",
                "resources": {"memory_mib": 512, "download_mib": 128, "estimated_minutes": 2},
                "phases": {k: True for k in ("setup", "apply", "verify", "cleanup")},
                "oracle": "generated", "receipt_contract": "truenas-capsule-execution/v1",
                "retry_policy": "none", "mutating": True, "cleanup_required": True}]}

    def validate(self, doc, registry=None):
        doc["manifest_sha256"] = mod.manifest_digest(doc)
        return mod.validate_manifest(self.write("manifest.json", doc), self.target,
            self.write("providers.json", self.registry if registry is None else registry))

    def test_registered_pairs_preserved(self):
        for row in self.registry["providers"]:
            with self.subTest(provider=row["id"]):
                self.assertEqual(self.validate(self.manifest(row["id"], row["kind"]))["capsule_count"], 1)

    def test_other_kinds_refused_for_each_provider(self):
        for row in self.registry["providers"]:
            for kind in sorted(mod.KINDS - {row["kind"]}):
                with self.subTest(provider=row["id"], kind=kind):
                    with self.assertRaisesRegex(mod.SessionError, "provider kind mismatch"):
                        self.validate(self.manifest(row["id"], kind))

    def test_missing_or_invalid_registry_kind_refused(self):
        for value in (None, "", "invented", True, []):
            with self.subTest(value=value):
                registry = copy.deepcopy(self.registry)
                registry["providers"][0]["kind"] = value
                with self.assertRaises(mod.SessionError):
                    self.validate(self.manifest("litellm-t6", "foundry-product"), registry)

    def test_duplicate_provider_refused(self):
        registry = copy.deepcopy(self.registry)
        registry["providers"].append(dict(registry["providers"][0]))
        with self.assertRaisesRegex(mod.SessionError, "duplicate capsule provider"):
            self.validate(self.manifest("litellm-t6", "foundry-product"), registry)

    def test_unregistered_vm_provider_refused(self):
        with self.assertRaisesRegex(mod.SessionError, "not registered"):
            self.validate(self.manifest("fixture-native-vm", "vm-management-plane"))

    def test_explicit_kind_registry_only_static_validation(self):
        registry = copy.deepcopy(self.registry)
        registry["providers"].append({"id": "fixture-native-vm", "kind": "vm-management-plane"})
        result = self.validate(self.manifest("fixture-native-vm", "vm-management-plane"), registry)
        self.assertEqual(result["capsule_count"], 1)
        self.assertNotIn("native_launch_authorized", result)
        with self.assertRaisesRegex(mod.SessionError, "provider kind mismatch"):
            self.validate(self.manifest("fixture-native-vm", "foundry-product"), registry)

    def test_existing_hash_and_budget_guards_preserved(self):
        doc = self.manifest("litellm-t6", "foundry-product")
        doc["budget"]["guest_memory_mib"] = 10240
        with self.assertRaisesRegex(mod.SessionError, "8-GiB guardrail"):
            self.validate(doc)
        doc = self.manifest("litellm-t6", "foundry-product")
        doc["manifest_sha256"] = mod.manifest_digest(doc)
        doc["capsules"][0]["namespace"] = "rdte-changed"
        with self.assertRaisesRegex(mod.SessionError, "manifest_sha256 mismatch"):
            mod.validate_manifest(self.write("manifest.json", doc), self.target,
                self.write("providers.json", self.registry))


if __name__ == "__main__":
    unittest.main()
