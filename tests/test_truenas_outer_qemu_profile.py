#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_outer_qemu_profile as qemu


class ProfileTests(unittest.TestCase):
    def test_stock_default_and_fixed_accelerator(self):
        row = qemu.profile("stock")
        self.assertEqual(row["executable"], "/usr/bin/qemu-system-x86_64")
        self.assertEqual(row["accelerator"], "kvm")

    def test_cre_is_explicitly_refused_not_fallback(self):
        with mock.patch.object(qemu, "trusted_file") as probe:
            with self.assertRaisesRegex(qemu.ProfileError, "no fallback"):
                qemu.resolve("qemu-cre")
            probe.assert_not_called()

    def test_unknown_profile_refused(self):
        with self.assertRaisesRegex(qemu.ProfileError, "unknown runtime profile"):
            qemu.profile("custom")

    def test_registry_cannot_select_arbitrary_executable(self):
        data = json.loads(qemu.REGISTRY.read_text())
        data["profiles"][0]["executable"] = "/tmp/untrusted"
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "registry.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(qemu.ProfileError, "path or accelerator drift"):
                qemu.profile("stock", path)

    def test_cre_cannot_be_enabled_by_renaming_state(self):
        data = json.loads(qemu.REGISTRY.read_text())
        data["profiles"][1]["state"] = "qualified"
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "registry.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(qemu.ProfileError, "not admitted"):
                qemu.profile("qemu-cre", path)

    def test_qualified_cre_binding_requires_exact_digest(self):
        with tempfile.TemporaryDirectory() as td:
            fixture = pathlib.Path(td) / "fixture"
            fixture.write_bytes(b"synthetic release identity only")
            row = {"id": "qemu-cre", "executable": qemu.PATHS["qemu-cre"],
                   "source": "reviewed-public-runtime-release", "accelerator": "kvm",
                   "state": "qualified", "producer_commit": "a" * 40,
                   "qualification_receipt": "b" * 64,
                   "executable_sha256": qemu.sha256_file(fixture)}
            with mock.patch.object(qemu, "profile", return_value=row), mock.patch.object(qemu, "trusted_file", return_value=fixture):
                result = qemu.resolve("qemu-cre")
                self.assertEqual(result["profile"], "qemu-cre")
                self.assertFalse(result["cre_instrumentation_qualified"])
                fixture.write_bytes(b"changed")
                with self.assertRaisesRegex(qemu.ProfileError, "digest mismatch; no fallback"):
                    qemu.resolve("qemu-cre")

    def test_missing_or_duplicate_profile_fails(self):
        data = json.loads(qemu.REGISTRY.read_text())
        data["profiles"].append(data["profiles"][0])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "registry.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(qemu.ProfileError, "duplicate"):
                qemu.profile("stock", path)

    def test_resolved_receipt_does_not_claim_guest_or_cre_qualification(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "fixture"
            path.write_bytes(b"synthetic executable")
            with mock.patch.object(qemu, "trusted_file", return_value=path):
                row = qemu.resolve("stock")
            self.assertEqual(row["executable_sha256"], qemu.sha256_file(path))
            self.assertFalse(row["cre_instrumentation_qualified"])
            self.assertFalse(row["guest_execution_observed"])

    def test_cli_cre_refusal_before_guest_state_exists(self):
        script = ROOT / "scripts/gha_kvm_truenas_rdte.sh"
        with tempfile.TemporaryDirectory() as td:
            state = pathlib.Path(td) / "absent-state"
            receipt = pathlib.Path(td) / "absent.json"
            cp = subprocess.run(["bash", str(script), "--out", str(receipt),
                                 "--state-dir", str(state), "--qemu-runtime", "qemu-cre"],
                                capture_output=True, text=True, timeout=10)
            self.assertEqual(cp.returncode, 2)
            self.assertIn("no fallback", cp.stderr)
            self.assertFalse(state.exists())
            self.assertFalse(receipt.exists())


if __name__ == "__main__":
    unittest.main()
