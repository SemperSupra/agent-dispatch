"""Verify synthetic Cedar receipts offline through the assignment oracle."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import gha_assignment_contract as contract
import gha_assignment_execute as executor
import gha_workload_request as request
import verify_gha_assignment_receipt as verifier
from verify_gha_typed_receipt import VerdictError


class CedarReceiptTests(unittest.TestCase):
    def setUp(self):
        self.source = "2" * 40
        self.created = "2024-01-01T00:00:01Z"
        self.assignment = json.dumps(dict(
            schema=contract.SCHEMA, assignment_id="offline-cedar-smoke",
            nonce="1" * 32, source_sha=self.source, authority_sha256="3" * 64,
            profile_id=request.CEDAR_PROFILE, profile_sha256=request.CEDAR_DIGEST,
            data_class="public-synthetic", max_attempts=1, max_cost_usd=0,
            issued_at="2024-01-01T00:00:00Z", expires_at="2024-01-01T00:05:00Z"))
        plan = contract.admit(self.assignment, trusted_source_sha=self.source,
                              now=contract._timestamp(self.created))
        self.doc = dict(
            schema=executor.RECEIPT_V2, assignment_id=plan["assignment_id"],
            assignment_sha256=plan["assignment_sha256"], authority_sha256=plan["authority_sha256"],
            profile_id=request.CEDAR_PROFILE, expires_at=plan["expires_at"],
            nonce_sha256=hashlib.sha256(plan["nonce"].encode()).hexdigest(),
            request_path=request.CEDAR_PATH, request_sha256=request.CEDAR_DIGEST,
            data_class="public-synthetic", workload=request.CEDAR_PROFILE, qualified=True,
            requested_runner="ubuntu-24.04", observed_architecture="x86_64", shape_verified=True,
            run_attempt="1", run_id="1001", source_sha=self.source,
            result=dict(classification="PASS", controls=3, trials=10, elapsed_ms=15128,
                        node_version="v22.23.5", chrome_version="Google Chrome 158.0.8127.88",
                        fixture_sha256="29a38df816a1ec53e1cb9bafe57cb254f03c7507979b5550fee00f8c09457d34",
                        fixture_retired=True, oracle_verified=True))

    def verify(self, **kwargs):
        raw = json.dumps(self.doc).encode()
        return verifier.evaluate(
            assignment_json=self.assignment, receipt_bytes=raw, trusted_source_sha=self.source,
            trusted_run_id="1001", trusted_runner="ubuntu-24.04", trusted_native_created_at=self.created,
            trusted_receipt_sha256=hashlib.sha256(raw).hexdigest(), **kwargs)

    def test_exact_and_newer_node(self):
        self.assertEqual(self.verify()["classification"], "PASS")
        self.doc["result"].update(node_version="v24.0.0", elapsed_ms=300000)
        self.assertEqual(self.verify()["oracle_classification"], "PASS")

    def test_tampering_with_recomputed_hash(self):
        original = self.doc["result"]
        for field, value in (
            ("controls", 3.0), ("controls", 2), ("trials", 10.0), ("trials", 9),
            ("elapsed_ms", False), ("elapsed_ms", -1), ("elapsed_ms", 300001),
            ("node_version", "v21.9.9"), ("node_version", "v22.2.1-dev"), ("node_version", 22),
            ("chrome_version", "Chromium 158.0.8127.88"), ("chrome_version", "Google Chrome 158"),
            ("fixture_retired", 1), ("fixture_retired", False), ("oracle_verified", 1),
            ("fixture_sha256", "0" * 64), ("classification", "FAIL"), ("extra", True),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(VerdictError):
                self.doc["result"] = {**original, field: value}
                self.verify()

    def test_no_extra_evidence_and_no_retry(self):
        with self.assertRaisesRegex(VerdictError, "CEDAR_ORACLE_MISMATCH"):
            self.verify(workload_evidence=b"extra")
        self.doc["run_attempt"] = "2"
        with self.assertRaisesRegex(VerdictError, "RECEIPT_PROVENANCE_MISMATCH"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
