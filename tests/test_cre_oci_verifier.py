import copy
import importlib.util
import pathlib
import unittest

script = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "verify_cre_oci.py"
spec = importlib.util.spec_from_file_location("cre_oci_verifier", script)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def valid():
    return {
        "schema": "cre.oci.synthetic-qemu-qualification/1",
        "sourceCommit": "a" * 40,
        "qualifiedClaim": "CONTAINER_AND_SOURCE_KNOWN_QEMU_USER_MIPS_GUEST_ONLY",
        "containerExecution": "PASS",
        "nativeQemuExecution": "PASS",
        "dockerArchiveLoadReplay": "PASS",
        "unsupportedProfile": {"outcome": "REJECTED"},
        "ghcrPublication": "SEPARATE_GATE",
        "ownedContainerAbsentAfterCleanup": True,
        "images": {
            k: {"user": "65532:65532", "dockerArchiveSha256": "b" * 64}
            for k in verifier.EXPECTED_NAMES
        },
        **{
            k: False for k in (
                "protectedFirmwarePresent", "actualCREWorkspaceConnected",
                "nativeKernelOrBoardEmulation", "physicalCPUIdentified",
                "trustedSandboxProved", "independentGuestPersistentEffectVerified",
                "hostKvmUsed", "physicalRouterContact",
            )
        },
    }


class SourceNeutralOCIContract(unittest.TestCase):
    def test_expected_constrained_status(self):
        self.assertEqual(verifier.verify(valid())["status"], "PASS")

    def test_negative_claims_refused(self):
        for key in (
            "protectedFirmwarePresent", "actualCREWorkspaceConnected",
            "nativeKernelOrBoardEmulation", "physicalCPUIdentified",
            "trustedSandboxProved", "independentGuestPersistentEffectVerified",
            "hostKvmUsed", "physicalRouterContact",
        ):
            with self.subTest(key=key):
                v = valid()
                v[key] = True
                with self.assertRaises(verifier.Refusal):
                    verifier.verify(v)

    def test_cpu_negative_and_archive_identity_refuse(self):
        for field, replacement in (
            ("nativeQemuExecution", "NOT_RUN"),
            ("dockerArchiveLoadReplay", "UNKNOWN"),
            ("containerExecution", "PASS_SIMULATED"),
        ):
            v = valid()
            v[field] = replacement
            with self.assertRaises(verifier.Refusal):
                verifier.verify(v)
        v = valid()
        v["unsupportedProfile"]["outcome"] = "PASS"
        with self.assertRaises(verifier.Refusal):
            verifier.verify(v)
        v = valid()
        v["images"]["cre-qemu-user-r0"]["dockerArchiveSha256"] = "wrong"
        with self.assertRaises(verifier.Refusal):
            verifier.verify(v)

    def test_no_unauthorized_ghcr_or_root(self):
        v = valid()
        v["ghcrPublication"] = "PUBLIC_RELEASED"
        with self.assertRaises(verifier.Refusal):
            verifier.verify(v)
        v = valid()
        v["images"]["cre-oci-core-r0"]["user"] = "root"
        with self.assertRaises(verifier.Refusal):
            verifier.verify(v)

    def test_retirement_claim_must_be_verified(self):
        v = valid()
        v["ownedContainerAbsentAfterCleanup"] = False
        with self.assertRaises(verifier.Refusal):
            verifier.verify(v)

    def test_source_bound_and_missing_fields(self):
        for sha in ("", "Z" * 40, "a" * 39):
            v = valid()
            v["sourceCommit"] = sha
            with self.assertRaises(verifier.Refusal):
                verifier.verify(v)
        with self.assertRaises(verifier.Refusal):
            verifier.verify({})


if __name__ == "__main__":
    unittest.main()
