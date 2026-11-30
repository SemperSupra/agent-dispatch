import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import check_retained_pcas as retained


class TerminalTests(unittest.TestCase):
    def test_ordered_raw_pairs(self):
        prefix = ["[R +0.090000] readl 0x57000000", "[S +0.091000] OK 0x0000000012b000a1"]
        request = "[R +0.100000] readl 0x58000088"
        response = "[S +0.101000] OK 0x0000000000000001"
        close = "[I +0.102000] CLOSED"
        events = [["readl 0x57000000", "OK 0x0000000012b000a1"],
                  ["readl 0x58000088", "OK 0x0000000000000001"]]
        self.assertEqual(retained.compare_raw_pairs(prefix + [request, response, close], events), 2)
        cases = {
            "reversed": [response, request, close],
            "duplicate_request": [request, request, response, close],
            "duplicate_response": [request, response, response, close],
            "duplicate_close": [request, response, close, close],
            "missing_close": [request, response],
            "intervening_fail": [request, "[S +0.100500] FAIL synthetic", response, close],
            "trailing_fail": [request, response, "[S +0.101500] FAIL synthetic", close],
            "unrecognized_request": ["[R +0.100000] readb 0x58000088", response, close],
            "unknown_event": [request, "[X +0.101000] OK 0x0000000000000001", close],
            "backward_reply": [request, response.replace("0.101000", "0.099000"), close],
            "backward_close": [request, response, close.replace("0.102000", "0.098000")],
            "malformed_clock": [request.replace("0.100000", ".."), response, close],
            "wrong_readback": [request, response.replace("00000001", "00000003"), close],
            "oversized_readback": [request, response.replace("0x00000000", "0x00000001"), close],
            "wrong_address": [request.replace("58000088", "5800008c"), response, close],
        }
        for name, suffix in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                retained.compare_raw_pairs(prefix + suffix, events)


class RetainedArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.getenv("PCAS_RETAINED_ARCHIVE")
        if not path:
            raise unittest.SkipTest("set PCAS_RETAINED_ARCHIVE to the downloaded exact ZIP")
        cls.path = Path(path)
        cls.files = retained.read_archive(cls.path)

    def test_exact_artifact_and_coverage(self):
        result = retained.validate_archive(self.path)
        self.assertTrue(result["artifact"]["archive_digest_matched"])
        self.assertFalse(result["artifact"]["cryptographic_provenance_authenticated"])
        self.assertFalse(result["binary_present"])
        self.assertEqual(result["whole_capture_loss"], "unknown")
        self.assertEqual(result["execution_incarnation"], "unknown")
        self.assertEqual(result["observation_attribution"], "retained_archive_member")
        self.assertEqual(result["validation"], "pass")
        semantics = retained.validate_files(self.files)
        self.assertEqual(semantics["validation"], "semantic_checks_only")
        self.assertNotIn("artifact", semantics)
        self.assertNotIn("observation_attribution", semantics)
        self.assertIsNone(result["device_reported_stages"]["disabled"])
        self.assertFalse(result["actuation_authority"])
        for name, coverage in result["coverage"].items():
            with self.subTest(arm=name):
                self.assertEqual(coverage["raw_pairs_reconciled"], 78)
                self.assertEqual(coverage["raw_prefix_unavailable_pairs"], 147 if name == "disabled" else 151)

    def test_cli_report_uses_stable_utf8_bytes(self):
        expected = json.dumps(retained.validate_archive(self.path), indent=2) + "\n"
        actual = subprocess.check_output([sys.executable, "-B", retained.__file__, str(self.path)])
        self.assertEqual(actual, expected.encode("utf-8"))

    def test_refuses_different_archive_bytes(self):
        raw = bytearray(self.path.read_bytes())
        raw[-5] ^= 1
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "corrupted.zip"
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "ZIP length or SHA-256"):
                retained.validate_archive(path)

    def test_refuses_changed_identity_fields(self):
        for filename in ("build-identity.json", "executable-sha256.txt", "fixture-source.txt", "input-git-blobs.txt",
                         "donor-commit.txt", "workflow-checkout.txt", retained.COMPUTE_RECEIPT):
            corrupted = self.files.copy()
            if filename == "build-identity.json":
                identity = json.loads(corrupted[filename])
                identity["fixture_revision"] = "0" * 40
                corrupted[filename] = json.dumps(identity).encode()
            else:
                corrupted[filename] += b"\n"
            with self.subTest(file=filename), self.assertRaises(ValueError):
                retained.validate_files(corrupted)

    def test_refuses_duplicate_build_identity_field(self):
        corrupted = self.files.copy()
        filename = "build-identity.json"
        corrupted[filename] = corrupted[filename].replace(b"{", b'{"donor_revision":"shadow",', 1)
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            retained.validate_files(corrupted)

    def test_refuses_missing_device_evidence(self):
        corrupted = self.files.copy()
        del corrupted["qtest/valid-device.log"]
        with self.assertRaisesRegex(ValueError, "member set"):
            retained.validate_files(corrupted)

    def test_refuses_reordered_device_stages(self):
        corrupted = self.files.copy()
        filename = "qtest/valid-device.log"
        lines = corrupted[filename].splitlines(keepends=True)
        lines[-4], lines[-3] = lines[-3], lines[-4]
        corrupted[filename] = b"".join(lines)
        with self.assertRaisesRegex(ValueError, "device-stage sequence"):
            retained.validate_files(corrupted)

    def test_refuses_out_of_contract_staging_delta(self):
        mutated = self.files.copy()
        filename = "qtest/changed_operand-qtest.json"
        trace = json.loads(mutated[filename])
        trace["events"][1][0] = trace["events"][1][0].replace("0x00002000", "0x00002004")
        trace["events"][2][1] = trace["events"][2][1].replace("00002000", "00002004")
        mutated[filename] = json.dumps(trace).encode()
        with self.assertRaisesRegex(ValueError, "staged arm differs beyond"):
            retained.validate_files(mutated)

    def test_refuses_wrong_output_guard(self):
        mutated = self.files.copy()
        filename = "qtest/plain-qtest.json"
        trace = json.loads(mutated[filename])
        trace["events"][-5][1] = "OK 0x0000000000000000"
        mutated[filename] = json.dumps(trace).encode()
        with self.assertRaisesRegex(ValueError, "final result, guards, or control differ"):
            retained.validate_files(mutated)

    def test_refuses_missing_raw_prefix_boundary(self):
        mutated = self.files.copy()
        filename = "qtest/valid-qtest.json"
        trace = json.loads(mutated[filename])
        trace["stderr_tail"] = trace["stderr_tail"].replace("0x0000000000000000\n", "0x0000000000000010\n", 1)
        mutated[filename] = json.dumps(trace).encode()
        with self.assertRaisesRegex(ValueError, "expected clipped reply"):
            retained.validate_files(mutated)

    def test_refuses_boolean_exit(self):
        mutated = self.files.copy()
        filename = "qtest/valid-qtest.json"
        trace = json.loads(mutated[filename])
        trace["exit"] = False
        mutated[filename] = json.dumps(trace).encode()
        with self.assertRaisesRegex(ValueError, "integer exit zero"):
            retained.validate_files(mutated)


if __name__ == "__main__":
    unittest.main()
