"""Contract and evidence checks for the fixed Tool Belt typed profile."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import gha_assignment_execute as assignment
import gha_workload_request as request
import toolbelt_timeline_profile as toolbelt
import verify_gha_assignment_receipt as verify_assignment
import verify_gha_typed_receipt as verify


SOURCE = "1" * 40
RUN = "1234"
RUNNER = "ubuntu-24.04"
CLOCK = datetime(2026, 12, 13, tzinfo=timezone.utc)


class ToolBeltProfileTests(unittest.TestCase):
    def test_exact_zero_cost_x64_profile(self):
        fixed = request.plan(toolbelt.REQUEST)
        self.assertEqual(fixed["request_sha256"],
                         "79cfed67528a4922deb3b37d684db41ba01690066bbb7bc737d439dce30b85c8")
        self.assertEqual(fixed["workload"], toolbelt.PROFILE)
        self.assertEqual(fixed["runner"], RUNNER)
        self.assertEqual(fixed["timeout_seconds"], 240)
        self.assertEqual(fixed["max_attempts"], 1)
        self.assertEqual(fixed["max_cost_usd"], 0)

    def test_alternate_request_or_runner_refused(self):
        template, _ = request.read_request(toolbelt.REQUEST)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            requests = root / "requests" / "gha"
            requests.mkdir(parents=True)
            with mock.patch.multiple(request, ROOT=root, REQUEST_DIR=requests):
                (requests / "probe-alias.json").write_text(json.dumps(template), encoding="utf-8")
                with self.assertRaisesRegex(request.Denied, "TOOLBELT_FIXED_PROFILE_REQUIRED"):
                    request.plan("requests/gha/probe-alias.json")
                (root / toolbelt.REQUEST).write_text(
                    json.dumps({**template, "runner": "ubuntu-24.04-arm"}), encoding="utf-8")
                with self.assertRaisesRegex(request.Denied, "TOOLBELT_FIXED_PROFILE_REQUIRED"):
                    request.plan(toolbelt.REQUEST)

    def test_native_toolbelt_run_requires_first_attempt_before_execution(self):
        digest = request.plan(toolbelt.REQUEST)["request_sha256"]
        effect = {"classification": "PASS", "oracle_verified": True}
        with mock.patch.object(request.platform, "system", return_value="Linux"), \
                mock.patch.object(request.platform, "machine", return_value="x86_64"), \
                mock.patch.object(request, "_execute", return_value=effect) as execute:
            for attempt in (None, "2", "01"):
                env = {"RUNNER_ARCH": "X64"}
                if attempt is not None:
                    env["GITHUB_RUN_ATTEMPT"] = attempt
                with self.subTest(attempt=attempt), mock.patch.dict(request.os.environ, env, clear=True):
                    with self.assertRaisesRegex(request.Denied, "TOOLBELT_FIRST_NATIVE_ATTEMPT_REQUIRED"):
                        request.run(toolbelt.REQUEST, digest)
                    execute.assert_not_called()
            with mock.patch.dict(request.os.environ, {"RUNNER_ARCH": "X64", "GITHUB_RUN_ATTEMPT": "1"}, clear=True):
                receipt = request.run(toolbelt.REQUEST, digest)
                self.assertTrue(receipt["qualified"])
                self.assertEqual(receipt["run_attempt"], "1")
                execute.assert_called_once_with(toolbelt.PROFILE, 240)

    def native_receipt(self, digest):
        plan = request.plan(toolbelt.REQUEST)
        result = {
            "schema": request.RECEIPT, "assignment_id": plan["assignment_id"],
            "data_class": "public-synthetic", "observed_architecture": "x86_64", "qualified": True,
            "request_path": toolbelt.REQUEST, "request_sha256": plan["request_sha256"],
            "requested_runner": RUNNER, "run_attempt": "1", "run_id": RUN, "shape_verified": True,
            "source_sha": SOURCE, "workload": toolbelt.PROFILE,
            "result": {
                "classification": "PASS", "oracle_verified": True, "fixture_retired": True,
                "runtime_evidence_sha256": digest, "harness_commit": toolbelt.HARNESS_COMMIT,
                "foundry_commit": toolbelt.FOUNDRY_COMMIT,
            },
        }
        self.assertEqual(set(result), verify.RECEIPT_FIELDS)
        return result

    def verify_native(self, data, evidence):
        raw = json.dumps(data).encode()
        return verify.evaluate(
            manifest_path=toolbelt.REQUEST, receipt_bytes=raw, trusted_source_sha=SOURCE,
            trusted_run_id=RUN, trusted_runner=RUNNER, trusted_receipt_sha256=hashlib.sha256(raw).hexdigest(),
            workload_evidence=evidence,
        )

    def test_typed_receipt_requires_exact_raw_evidence_and_retirement(self):
        fixture = b"synthetic stand-in for the separately qualified original JSON"
        digest = hashlib.sha256(fixture).hexdigest()
        receipt = self.native_receipt(digest)
        with mock.patch.object(toolbelt, "GOLD_EVIDENCE_SHA256", digest):
            self.assertEqual(self.verify_native(receipt, fixture)["classification"], "PASS")
            for evidence in (None, b"", fixture + b"!"):
                with self.subTest(evidence=evidence), self.assertRaises(verify.VerdictError):
                    self.verify_native(receipt, evidence)
            for field, value in (("fixture_retired", False), ("foundry_commit", "5" * 40),
                                 ("harness_commit", "6" * 40), ("runtime_evidence_sha256", "9" * 64)):
                changed = {**receipt, "result": {**receipt["result"], field: value}}
                with self.subTest(field=field), self.assertRaises(verify.VerdictError):
                    self.verify_native(changed, fixture)

    def test_dynamic_receipt_cannot_bypass_raw_evidence_check(self):
        fixture = b"synthetic stand-in for the exact workload evidence"
        digest = hashlib.sha256(fixture).hexdigest()
        receipt = self.native_receipt(digest)
        envelope = json.dumps({
            "schema": "gha-typed-assignment/v1", "assignment_id": "toolbelt-synthetic-test",
            "nonce": "2" * 32, "profile_id": toolbelt.PROFILE,
            "profile_sha256": receipt["request_sha256"], "source_sha": SOURCE,
            "authority_sha256": "3" * 64, "issued_at": "2026-12-13T00:00:00Z",
            "expires_at": "2026-12-13T00:01:00Z", "data_class": "public-synthetic",
            "max_attempts": 1, "max_cost_usd": 0,
        })
        plan = assignment.contract.admit(envelope, trusted_source_sha=SOURCE, now=CLOCK)
        native = {
            **receipt, "schema": assignment.RECEIPT_V2, "assignment_id": plan["assignment_id"],
            "assignment_sha256": plan["assignment_sha256"], "authority_sha256": plan["authority_sha256"],
            "profile_id": plan["profile_id"], "nonce_sha256": hashlib.sha256(plan["nonce"].encode()).hexdigest(),
            "expires_at": plan["expires_at"],
        }
        raw = json.dumps(native).encode()
        options = {
            "assignment_json": envelope, "receipt_bytes": raw, "trusted_source_sha": SOURCE,
            "trusted_run_id": RUN, "trusted_runner": RUNNER, "now": CLOCK,
            "trusted_receipt_sha256": hashlib.sha256(raw).hexdigest(),
        }
        with mock.patch.object(toolbelt, "GOLD_EVIDENCE_SHA256", digest):
            self.assertEqual(verify_assignment.evaluate(**options, workload_evidence=fixture)["classification"], "PASS")
            with self.assertRaisesRegex(verify_assignment.base.VerdictError, "TOOLBELT_INTEGRITY_OR_RETIREMENT"):
                verify_assignment.evaluate(**options)


if __name__ == "__main__":
    unittest.main()
