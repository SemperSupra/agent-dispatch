"""Offline unit tests for TrueNAS 25.04.2.6 guest ISO provisioning."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_guest_provision as prov


class GuestProvisionTests(unittest.TestCase):
    def test_pinned_constants(self):
        self.assertEqual(prov.TARGET_VERSION, "25.04.2.6")
        self.assertEqual(prov.ISO_NAME, "TrueNAS-SCALE-25.04.2.6.iso")
        self.assertEqual(
            prov.ISO_URL,
            "https://download.truenas.com/TrueNAS-SCALE-Fangtooth/"
            "25.04.2.6/TrueNAS-SCALE-25.04.2.6.iso",
        )
        self.assertEqual(
            prov.SHA256_URL,
            "https://download.truenas.com/TrueNAS-SCALE-Fangtooth/"
            "25.04.2.6/TrueNAS-SCALE-25.04.2.6.iso.sha256",
        )
        self.assertEqual(prov.CAPSULE_ROUTE, "bce-retained")

    def test_parse_sha256_sidecar(self):
        digest_upper = "A" * 64
        digest_lower = "a" * 64
        self.assertEqual(
            prov.parse_sha256_sidecar(f"{digest_upper}  {prov.ISO_NAME}\n"),
            digest_lower,
        )
        self.assertEqual(
            prov.parse_sha256_sidecar(f"{digest_lower} *{prov.ISO_NAME}\n"),
            digest_lower,
        )
        self.assertEqual(
            prov.parse_sha256_sidecar(f"  {digest_upper}  \n"),
            digest_lower,
        )

        invalid_inputs = [
            "",
            "   \n",
            "not-hex  " + prov.ISO_NAME,
            "a" * 63 + f"  {prov.ISO_NAME}",
            f"{digest_lower}  other.iso",
            f"{digest_lower}  {prov.ISO_NAME}\n{digest_lower}  {prov.ISO_NAME}\n",
            f"{digest_lower}  {prov.ISO_NAME} extra",
            None,
        ]
        for bad in invalid_inputs:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "invalid_sha256_sidecar"):
                    prov.parse_sha256_sidecar(bad)

    def test_build_manifest_payload_defaults_unapproved(self):
        digest = "B" * 64
        payload = prov.build_manifest_payload(
            occurrence_id="occ-123",
            image_path=Path("/var/lib/bce/TrueNAS-SCALE-25.04.2.6.iso"),
            image_sha256=digest,
        )
        self.assertEqual(
            payload,
            {
                "approved": False,
                "occurrence_id": "occ-123",
                "capsule_route": "bce-retained",
                "image": str(Path("/var/lib/bce/TrueNAS-SCALE-25.04.2.6.iso")),
                "image_sha256": "b" * 64,
                "target_version": "25.04.2.6",
            },
        )
        approved_payload = prov.build_manifest_payload(
            occurrence_id="occ-123",
            image_path="/tmp/guest.iso",
            image_sha256=digest,
            approved=True,
        )
        self.assertTrue(approved_payload["approved"])

        with self.assertRaisesRegex(ValueError, "invalid_occurrence_id"):
            prov.build_manifest_payload(
                occurrence_id="   ",
                image_path="/tmp/guest.iso",
                image_sha256=digest,
            )
        with self.assertRaisesRegex(ValueError, "invalid_image_sha256"):
            prov.build_manifest_payload(
                occurrence_id="occ-123",
                image_path="/tmp/guest.iso",
                image_sha256="short",
            )

    def test_provision_iso_valid_and_held(self):
        iso_bytes = b"synthetic-truenas-25.04.2.6-iso-payload"
        expected_digest = hashlib.sha256(iso_bytes).hexdigest()
        fetched = []

        def fake_fetcher(url, dest_path):
            fetched.append((url, Path(dest_path).name))
            if url == prov.SHA256_URL:
                Path(dest_path).write_text(
                    f"{expected_digest.upper()}  {prov.ISO_NAME}\n",
                    encoding="utf-8",
                )
            elif url == prov.ISO_URL:
                Path(dest_path).write_bytes(iso_bytes)
            else:
                raise AssertionError(f"unexpected url: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            result = prov.provision_iso(
                tmp,
                fetcher=fake_fetcher,
                expected_sha256=expected_digest,
            )
            iso_path = Path(tmp) / prov.ISO_NAME
            self.assertTrue(iso_path.is_file())
            self.assertEqual(
                fetched,
                [
                    (prov.SHA256_URL, f"{prov.ISO_NAME}.sha256"),
                    (prov.ISO_URL, prov.ISO_NAME),
                ],
            )
            self.assertEqual(
                result,
                {
                    "iso_path": str(iso_path),
                    "iso_sha256": expected_digest,
                    "target_version": "25.04.2.6",
                    "admission": "HELD",
                },
            )

    def test_provision_iso_digest_mismatch_unlinks_iso(self):
        iso_bytes = b"corrupted-iso-bytes"
        wrong_digest = "c" * 64

        def mismatch_fetcher(url, dest_path):
            if url == prov.SHA256_URL:
                Path(dest_path).write_text(
                    f"{wrong_digest}  {prov.ISO_NAME}\n",
                    encoding="utf-8",
                )
            elif url == prov.ISO_URL:
                Path(dest_path).write_bytes(iso_bytes)
            else:
                raise AssertionError(f"unexpected url: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "iso_sha256_mismatch"):
                prov.provision_iso(tmp, fetcher=mismatch_fetcher)
            self.assertFalse((Path(tmp) / prov.ISO_NAME).exists())

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "sidecar_sha256_mismatch"):
                prov.provision_iso(
                    tmp,
                    fetcher=mismatch_fetcher,
                    expected_sha256="d" * 64,
                )
            self.assertFalse((Path(tmp) / prov.ISO_NAME).exists())


if __name__ == "__main__":
    unittest.main()
