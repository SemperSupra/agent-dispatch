import copy
import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "fritz_cre_receipt.py"
spec = importlib.util.spec_from_file_location("fritz_cre_receipt", path)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
SOURCE = "a" * 40

def valid():
    return {
        "schemaVersion": 1, "experiment": "fritz-instrumented-overlay-m1/v1",
        "classification": "M1_OBSERVABILITY_OVERLAY_PASS", "oracleSatisfied": True,
        "stockTarget": {"expectedSha256": bridge.EXACT_SHA, "observedSha256": bridge.EXACT_SHA,
                        "expectedBytes": bridge.EXACT_BYTES, "observedBytes": bridge.EXACT_BYTES},
        "overlay": {"changedPaths": [bridge.HELPER], "allDestinationsAbsentInStock": True,
                    "stockFilesReplaced": False, "stockSemanticsExpectedToChange": False,
                    "manifestSha256": "b" * 64},
        "execution": {"guestPath": bridge.HELPER, "cpuProfile": "24KEc", "exitCode": 0,
                      "safeResultValidated": True,
                      "parsedSafeResult": {"schemaVersion": 1, "helper": "fritz-observe-supervisor/v1",
                                           "supervisorControlSocket": False}},
        "safety": {name: False for name in bridge.FALSE_SAFETY},
        "disposal": {"derivedRootDurable": False, "cleanupByEphemeralRunner": True},
    }

class ConsumerContract(unittest.TestCase):
    def test_projection_is_deterministic_bounded_and_truthful(self):
        r = valid()
        r["secretMaterial"] = "DO-NOT-EXPORT"
        a = bridge.project(r, SOURCE)
        b = bridge.project(r, SOURCE)
        self.assertEqual(a, b)
        self.assertNotIn("DO-NOT-EXPORT", str(a))
        self.assertEqual(a["assessment"]["nativeCRELiveSession"], "NOT_CONNECTED")
        self.assertEqual(a["assessment"]["independentPhysicalValidation"], "NOT_RUN")
        self.assertEqual(a["observer"]["class"], "environment-observed")

    def test_each_mutation_and_privacy_boundary_refuses(self):
        for name in bridge.FALSE_SAFETY:
            with self.subTest(name=name):
                r = valid()
                r["safety"][name] = True
                with self.assertRaises(bridge.AdmissionError):
                    bridge.project(r, SOURCE)
        for field, value in (("changedPaths", ["/etc/passwd"]), ("stockFilesReplaced", True),
                             ("allDestinationsAbsentInStock", False)):
            r = valid()
            r["overlay"][field] = value
            with self.assertRaises(bridge.AdmissionError):
                bridge.project(r, SOURCE)

    def test_firmware_execution_and_provenance_rejection(self):
        cases = [
            ("stockTarget", "observedSha256", "0" * 64),
            ("stockTarget", "observedBytes", 3),
            ("execution", "exitCode", 1),
            ("execution", "safeResultValidated", False),
            ("execution", "cpuProfile", "unknown"),
            ("overlay", "manifestSha256", "bad"),
            ("disposal", "derivedRootDurable", True),
        ]
        for group, field, value in cases:
            with self.subTest(field=field):
                r = valid()
                r[group][field] = value
                with self.assertRaises(bridge.AdmissionError):
                    bridge.project(r, SOURCE)
        for sha in ("bad", "A" * 40):
            with self.assertRaises(bridge.AdmissionError):
                bridge.project(valid(), sha)

    def test_missing_and_failing_receipts_refuse(self):
        for case in (None, {}, {"schemaVersion": 1}, dict(valid(), oracleSatisfied=False)):
            with self.assertRaises(bridge.AdmissionError):
                bridge.project(case, SOURCE)

    def test_negative_allowlist_disallows_raw_error_leaks(self):
        r = valid()
        r["classification"], r["oracleSatisfied"] = "HARNESS_FAILURE", False
        r["failure"] = {"stage": "download", "reason": "HTTPError"}
        r["error"] = {"message": "private IP password"}
        r["otherSecret"] = "sensitive"
        out = bridge.project_failure(r, SOURCE)
        self.assertEqual(out["assessment"]["harnessOracle"], "FAIL")
        self.assertEqual(out["observer"]["class"], "harness-reported")
        self.assertEqual(out["failure"], {"stage": "download", "reason": "HTTPError"})
        self.assertNotIn("password", str(out))
        self.assertNotIn("sensitive", str(out))
        self.assertNotIn("observation", out)
        with self.assertRaises(bridge.AdmissionError):
            bridge.project(r, SOURCE)

    def test_negative_rejects_mutation_unknown_stage_reason(self):
        r = valid()
        r["classification"], r["oracleSatisfied"] = "HARNESS_FAILURE", False
        r["failure"] = {"stage": "guest_run", "reason": "Other"}
        bridge.project_failure(r, SOURCE)
        for field, val in (("stage", "../etc/shadow"), ("reason", "private secret")):
            bad = copy.deepcopy(r)
            bad["failure"][field] = val
            with self.assertRaises(bridge.AdmissionError):
                bridge.project_failure(bad, SOURCE)
        r["safety"]["physicalRouterContact"] = True
        with self.assertRaises(bridge.AdmissionError):
            bridge.project_failure(r, SOURCE)

    def test_negative_must_be_negative_and_correct_experiment(self):
        r = valid()
        with self.assertRaises(bridge.AdmissionError):
            bridge.project_failure(r, SOURCE)
        r["classification"], r["oracleSatisfied"] = "M1_OVERLAY_ORACLE_FAILURE", False
        r["failure"] = {"stage": "guest_run", "reason": "OracleMismatch"}
        bridge.project_failure(r, SOURCE)
        r["experiment"] = "another"
        with self.assertRaises(bridge.AdmissionError):
            bridge.project_failure(r, SOURCE)


    def test_mirror_byte_identity_never_infers_vendor_authenticity(self):
        success = bridge.project(valid(), SOURCE, "THIRD_PARTY_ARCHIVE_CANDIDATE")
        self.assertFalse(success["sourceAcquisition"]["sourceAcceptedForProduct"])
        self.assertEqual(success["sourceAcquisition"]["vendorSourceProvenance"], "NOT_ESTABLISHED")
        r = valid()
        r["classification"], r["oracleSatisfied"] = "HARNESS_FAILURE", False
        r["failure"] = {"stage": "download", "reason": "RuntimeError"}
        failed = bridge.project_failure(r, SOURCE, "THIRD_PARTY_ARCHIVE_CANDIDATE")
        self.assertEqual(failed["sourceAcquisition"], success["sourceAcquisition"])
        with self.assertRaises(bridge.AdmissionError):
            bridge.project(valid(), SOURCE, "OFFICIAL_BY_ASSERTION")


if __name__ == "__main__":
    unittest.main()
