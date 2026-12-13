"""Foundry singleton and independent receipt controls without hosted effects."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import foundry_directory_custody_profile as foundry
import gha_workload_request as request
import verify_gha_typed_receipt as verify


class DirectoryCustodyProfileTests(unittest.TestCase):
    def test_exact_x64_one_attempt_public_request(self):
        fixed = request.plan(foundry.REQUEST)
        self.assertEqual(fixed["request_sha256"],
                         "ace86ba60b7a04adc248d76fc7f5a4e2965671d0c07d8a081072af9cfcd71e4a")
        for field, value in {
            "workload": foundry.PROFILE, "runner": "ubuntu-24.04", "timeout_seconds": 240,
            "data_class": "public-synthetic", "max_attempts": 1, "max_cost_usd": 0,
        }.items():
            with self.subTest(field=field):
                self.assertEqual(fixed[field], value)

    def test_alias_or_nonfirst_native_attempt_cannot_execute(self):
        manifest, digest = request.read_request(foundry.REQUEST)
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            directory = root / "requests" / "gha"
            directory.mkdir(parents=True)
            (directory / "alias.json").write_text(json.dumps(manifest), encoding="utf-8")
            with mock.patch.multiple(request, ROOT=root, REQUEST_DIR=directory):
                with self.assertRaisesRegex(request.Denied, "FOUNDRY_DIRECTORY_FIXED_PROFILE_REQUIRED"):
                    request.plan("requests/gha/alias.json")
        with (mock.patch.object(request.platform, "system", return_value="Linux"),
              mock.patch.object(request.platform, "machine", return_value="x86_64"),
              mock.patch.object(request, "_execute", side_effect=AssertionError("unexpected execution")),
              mock.patch.dict(os.environ, {"RUNNER_ARCH": "X64", "GITHUB_RUN_ATTEMPT": "2"})):
            with self.assertRaisesRegex(request.Denied, "FOUNDRY_DIRECTORY_FIRST_NATIVE_ATTEMPT_REQUIRED"):
                request.run(foundry.REQUEST, digest)

    def test_exact_workload_member_required_and_retirement_independent(self):
        evidence = b"synthetic stand-in used only by the independent verifier unit test"
        digest = hashlib.sha256(evidence).hexdigest()
        plan = request.plan(foundry.REQUEST)
        result = {
            "classification": "PASS", "oracle_verified": True, "fixture_retired": True,
            "runtime_evidence_sha256": digest, "foundry_commit": foundry.CANDIDATE,
            "predecessor_commit": foundry.PREDECESSOR,
        }
        receipt = {
            "schema": request.RECEIPT, "assignment_id": plan["assignment_id"],
            "data_class": "public-synthetic", "observed_architecture": "x86_64", "qualified": True,
            "request_path": foundry.REQUEST, "request_sha256": plan["request_sha256"],
            "requested_runner": plan["runner"], "run_attempt": "1", "run_id": "1234",
            "shape_verified": True, "source_sha": "1" * 40, "workload": foundry.PROFILE,
        }

        def recheck(workload, result_fields):
            raw = json.dumps({**receipt, "result": result_fields}).encode()
            return verify.evaluate(
                manifest_path=foundry.REQUEST, receipt_bytes=raw, trusted_source_sha="1" * 40,
                trusted_run_id="1234", trusted_runner=plan["runner"],
                trusted_receipt_sha256=hashlib.sha256(raw).hexdigest(), workload_evidence=workload,
            )

        with mock.patch.object(foundry, "GOLD_EVIDENCE_SHA256", digest):
            self.assertEqual(recheck(evidence, result)["classification"], "PASS")
            for workload, claimed in (
                (None, result), (evidence + b"!", result), (evidence, {**result, "fixture_retired": False}),
                (evidence, {**result, "predecessor_commit": "2" * 40}),
            ):
                with self.subTest(claimed=claimed), self.assertRaisesRegex(
                    verify.VerdictError, "FOUNDRY_DIRECTORY_INTEGRITY_OR_RETIREMENT_EVIDENCE_MISMATCH"
                ):
                    recheck(workload, claimed)
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            self.assertTrue(foundry.fixtures_absent(root))
            (root / ".gha-typed" / foundry.SCRATCH).mkdir(parents=True)
            self.assertFalse(foundry.fixtures_absent(root))


if __name__ == "__main__":
    unittest.main()
