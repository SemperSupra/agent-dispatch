import importlib.util
from pathlib import Path
import unittest

s = Path(__file__).resolve().parents[1] / "scripts" / "verify_cre_ghcr_body.py"
spec = importlib.util.spec_from_file_location("cre_body", s)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def valid():
    return {
        "schema": "cre.oci.monitored-body-synthetic/1",
        "sourceCommit": "a" * 40,
        "imageRef": m.IMAGE,
        "qemuImageRef": m.QEMU_IMAGE,
        "qemuGhcrPullClass": "ANONYMOUS_PULL_PASS",
        "qemuBodyId": "d" * 64,
        "qemuGuestExecution": "NATIVE_MIPS32R2_USERMODE_EXIT_0",
        "qemuContainerAbsentAfterProviderInventory": True,
        "qemuNotPhysicalCPUProof": True,
        "ghcrPullClass": "ANONYMOUS_PULL_PASS",
        "execution": "EXTERNAL_PROVIDER_EXIT_0",
        "retirementScope": "EXACT_OWNED_DOCKER_CONTAINER_ONLY",
        "runtimeCredentialOrLease": "NOT_BOUND",
        "bodyId": "b" * 64,
        "foreignBodyId": "c" * 64,
        "ownedContainerAbsentAfterProviderInventory": True,
        "foreignContainerPreserved": True,
        "foreignRetirementRefused": True,
        "containerIdentityExact": True,
        "bodyRemovalIsDescendantAbsenceProof": False,
        "fullCREEmbodimentConnected": False,
        "hostileCodeContainmentVerified": False,
        "physicalDeviceContact": False,
    }


class BodyContract(unittest.TestCase):
    def test_valid_bounded_result(self):
        self.assertEqual(m.verify(valid())["status"], "PASS")

    def test_denied_and_absent_are_distinct(self):
        for key in ("foreignRetirementRefused", "foreignContainerPreserved",
                    "ownedContainerAbsentAfterProviderInventory", "containerIdentityExact"):
            with self.subTest(field=key):
                r = valid()
                r[key] = False
                with self.assertRaises(m.Refusal):
                    m.verify(r)

    def test_actor_cannot_self_certify_containment_or_scope(self):
        for key in ("bodyRemovalIsDescendantAbsenceProof", "fullCREEmbodimentConnected",
                    "hostileCodeContainmentVerified", "physicalDeviceContact"):
            with self.subTest(field=key):
                r = valid()
                r[key] = True
                with self.assertRaises(m.Refusal):
                    m.verify(r)

    def test_identity_and_lifetime_binding(self):
        for key, val in (("bodyId", "bad"), ("foreignBodyId", "b" * 64),
                         ("sourceCommit", "a" * 39), ("imageRef", "latest"),
                         ("retirementScope", "HOST_ALL_PROCESSES_ABSENT"),
                         ("runtimeCredentialOrLease", "ACTIVE")):
            with self.subTest(field=key):
                r = valid()
                r[key] = val
                with self.assertRaises(m.Refusal):
                    m.verify(r)

    def test_qemu_scope_and_retirement(self):
        for key, val in (
            ("qemuGhcrPullClass", "UNVERIFIED"),
            ("qemuImageRef", "latest"),
            ("qemuBodyId", "bad"),
            ("qemuGuestExecution", "SIMULATED_PASS"),
            ("qemuContainerAbsentAfterProviderInventory", False),
            ("qemuNotPhysicalCPUProof", False),
        ):
            with self.subTest(field=key):
                r = valid()
                r[key] = val
                with self.assertRaises(m.Refusal):
                    m.verify(r)

    def test_ghcr_auth_trust_boundary(self):
        for status in ("ANONYMOUS_DENIED", "GITHUB_LOGIN_UNVERIFIED", ""):
            r = valid()
            r["ghcrPullClass"] = status
            with self.assertRaises(m.Refusal):
                m.verify(r)


if __name__ == "__main__":
    unittest.main()
