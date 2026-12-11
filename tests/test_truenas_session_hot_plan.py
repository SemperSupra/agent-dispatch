#!/usr/bin/env python3
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_plan as hot
from truenas_session_manifest import SessionError, validate_manifest


class HotPairPlanTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.dirs = {}
        self.controls = {}
        self.composes = {}
        for provider, spec in hot.SPECS.items():
            path = self.root / provider
            path.mkdir()
            for name in spec["files"]:
                (path / name).write_text("synthetic " + name, encoding="utf-8")
            self.dirs[provider] = path
            self.controls[provider] = {"foundry_ref": spec["ref"], "runtime": {"app_name": spec["app"]}}
            self.composes[provider] = {"services": {"fixture": {"ports": [{"published": p} for p in spec["ports"]]}}}
        self.controls["litellm-t6"]["artifacts"] = {"values_sha256": hashlib.sha256((self.dirs["litellm-t6"] / "values.yaml").read_bytes()).hexdigest()}
        self.controls["wow-sidecar-t6"]["candidate"] = {"manifest_sha256": hashlib.sha256((self.dirs["wow-sidecar-t6"] / "candidate.json").read_bytes()).hexdigest()}
        self.targets = ROOT / "config/truenas-rdte-targets.json"
        self.providers = ROOT / "config/truenas-capsule-providers.json"

    def prepare(self):
        with mock.patch.object(hot.lite, "load_control", return_value=(self.controls["litellm-t6"], self.composes["litellm-t6"], b"", "fixture")), mock.patch.object(hot.wow, "load_control", return_value=(self.controls["wow-sidecar-t6"], self.composes["wow-sidecar-t6"])):
            return hot.prepare_pair(self.dirs["litellm-t6"], self.dirs["wow-sidecar-t6"], "tn-hot-contract-001", self.targets, self.providers)

    def test_pair_has_distinct_exact_ownership_and_valid_manifest(self):
        plan = self.prepare()
        self.assertEqual(plan["classification"], "PREPARED_NOT_ADMITTED")
        self.assertFalse(plan["native_launch_authorized"])
        self.assertFalse(plan["runtime_executed"])
        self.assertEqual(len(plan["bindings"]), 2)
        self.assertEqual(len({b["dataset"] for b in plan["bindings"]}), 2)
        self.assertEqual(plan["bindings"][0]["guest_tcp_ports"], [30401])
        self.assertEqual(plan["bindings"][1]["guest_tcp_ports"], [])
        p = self.root / "manifest.json"
        p.write_text(json.dumps(plan["manifest"]), encoding="utf-8")
        self.assertEqual(validate_manifest(p, self.targets, self.providers)["capsule_count"], 2)

    def test_bundle_drift_changes_manifest_identity(self):
        before = self.prepare()["manifest"]["manifest_sha256"]
        (self.dirs["litellm-t6"] / "compose.json").write_text("changed fixture", encoding="utf-8")
        self.assertNotEqual(before, self.prepare()["manifest"]["manifest_sha256"])

    def test_extra_file_is_refused(self):
        (self.dirs["wow-sidecar-t6"] / "extra").write_text("extra", encoding="utf-8")
        with self.assertRaisesRegex(SessionError, "file inventory"):
            self.prepare()

    def test_unplanned_port_is_refused(self):
        self.composes["wow-sidecar-t6"]["services"]["fixture"]["ports"] = [{"published": 30401}]
        with self.assertRaisesRegex(SessionError, "guest port set"):
            self.prepare()

    def test_source_ref_drift_is_refused(self):
        self.controls["wow-sidecar-t6"]["foundry_ref"] = "0" * 40
        with self.assertRaisesRegex(SessionError, "control identity drift"):
            self.prepare()

    def test_values_bytes_drift_is_refused(self):
        (self.dirs["litellm-t6"] / "values.yaml").write_text("changed values", encoding="utf-8")
        with self.assertRaisesRegex(SessionError, "values bytes drift"):
            self.prepare()

    def test_host_network_is_refused(self):
        self.composes["wow-sidecar-t6"]["services"]["fixture"]["network_mode"] = "host"
        with self.assertRaisesRegex(SessionError, "host networking"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
