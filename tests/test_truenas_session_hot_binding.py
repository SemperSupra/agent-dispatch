#!/usr/bin/env python3
import copy
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_binding as binding
import truenas_session_hot_plan as hot
from truenas_session_manifest import SessionError, manifest_digest


class HotBindingTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.lite = self.root / "lite"
        self.wow = self.root / "wow"
        self.lite.mkdir()
        self.wow.mkdir()
        self.password = self.root / "password"
        self.password.write_text("synthetic-secret", encoding="utf-8")
        self.plan = {"schema": "truenas-hot-pair-plan/v1", "classification": "PREPARED_NOT_ADMITTED",
                     "native_launch_authorized": False, "runtime_executed": False,
                     "manifest": {"session_id": "tn-hot-contract-001", "version": hot.VERSION},
                     "bindings": [{"provider": pid, "foundry_ref": spec["ref"]}
                                  for pid, spec in hot.SPECS.items()]}
        self.plan["manifest"]["manifest_sha256"] = manifest_digest(self.plan["manifest"])

    def verify(self, plan=None, lite=None, wow=None):
        with mock.patch.object(binding, "prepare_pair", return_value=self.plan):
            return binding.verify_pair(plan or self.plan, lite or self.lite, wow or self.wow,
                                       pathlib.Path("targets"), pathlib.Path("providers"))

    def test_exact_plan_revalidated_and_separate_contexts(self):
        checked = self.verify()
        context = binding.bind_context(checked, self.lite, self.wow, 18100, True, 18101, self.password)
        self.assertEqual(context["providers"]["litellm-t6"]["ports"], {"service": 18101})
        self.assertEqual(context["providers"]["wow-sidecar-t6"]["ports"], {})
        self.assertEqual(context["manifest_sha256"], self.plan["manifest"]["manifest_sha256"])
        self.assertFalse(context["native_launch_authorized"])
        self.assertFalse(context["native_forwarding_observed"])
        self.assertNotIn("synthetic-secret", str(context))

    def test_rehashed_plan_still_requires_exact_exporter_reconstruction(self):
        altered = copy.deepcopy(self.plan)
        altered["manifest"]["version"] = "different"
        altered["manifest"]["manifest_sha256"] = manifest_digest(altered["manifest"])
        with self.assertRaisesRegex(SessionError, "does not match"):
            self.verify(altered)

    def test_claimed_admission_refused(self):
        altered = copy.deepcopy(self.plan)
        altered["native_launch_authorized"] = True
        with self.assertRaisesRegex(SessionError, "prepared-not-admitted"):
            self.verify(altered)

    def test_stale_manifest_digest_refused(self):
        altered = copy.deepcopy(self.plan)
        altered["manifest"]["version"] = "different"
        with self.assertRaisesRegex(SessionError, "identity mismatch"):
            self.verify(altered)

    def test_overlapping_control_dirs_refused(self):
        with self.assertRaisesRegex(SessionError, "independent provider"):
            self.verify(wow=self.lite)
        nested = self.lite / "nested"
        nested.mkdir()
        with self.assertRaisesRegex(SessionError, "independent provider"):
            self.verify(wow=nested)

    def test_forwarding_collision_refused(self):
        with self.assertRaisesRegex(SessionError, "port collision"):
            binding.bind_context(self.plan, self.lite, self.wow, 18100, True, 18100, self.password)

    def test_symlink_credential_file_refused(self):
        link = self.root / "link"
        link.symlink_to(self.password)
        with self.assertRaisesRegex(SessionError, "credential"):
            binding.bind_context(self.plan, self.lite, self.wow, 18100, True, 18101, link)


if __name__ == "__main__":
    unittest.main()
