"""Offline unit tests for TrueNAS 25.04.2.6 guest ISO provisioning."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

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


class GuestProvisionCliTests(unittest.TestCase):
    def _run_main(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = prov.main(argv)
        return code, json.loads(buf.getvalue())

    def test_missing_or_invalid_args_fail_closed(self):
        for argv in ([], ["--unknown-flag"]):
            with self.subTest(argv=argv):
                code, payload = self._run_main(argv)
                self.assertEqual(code, 2)
                self.assertEqual(payload["admission"], "HELD")
                self.assertTrue(payload["error"])

    def test_invalid_expected_sha256_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = self._run_main(
                ["--dest-dir", tmp, "--expected-sha256", "not-hex"]
            )
            self.assertEqual(code, 2)
            self.assertEqual(
                payload,
                {"error": "invalid_expected_sha256", "admission": "HELD"},
            )

    def test_os_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                prov, "provision_iso", side_effect=OSError("disk_full")
            ):
                code, payload = self._run_main(["--dest-dir", tmp])
            self.assertEqual(code, 2)
            self.assertEqual(
                payload,
                {"error": "disk_full", "admission": "HELD"},
            )

    def test_cli_with_mocked_provision_and_manifest_out(self):
        digest = "e" * 64
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            iso_path = tmp_path / prov.ISO_NAME
            manifest_path = tmp_path / "nested" / "manifest.json"
            fake_result = {
                "iso_path": str(iso_path),
                "iso_sha256": digest,
                "target_version": prov.TARGET_VERSION,
                "admission": "HELD",
            }
            with mock.patch.object(
                prov, "provision_iso", return_value=fake_result
            ) as mocked:
                code, payload = self._run_main(
                    [
                        "--dest-dir",
                        str(tmp_path),
                        "--occurrence-id",
                        "occ-cli-1",
                        "--manifest-out",
                        str(manifest_path),
                        "--expected-sha256",
                        digest,
                    ]
                )
            mocked.assert_called_once_with(tmp_path, expected_sha256=digest)
            self.assertEqual(code, 0)
            self.assertEqual(payload["admission"], "HELD")
            self.assertEqual(payload["manifest_path"], str(manifest_path))
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertIs(manifest["approved"], False)
            self.assertEqual(
                manifest,
                {
                    "approved": False,
                    "occurrence_id": "occ-cli-1",
                    "capsule_route": "bce-retained",
                    "image": str(iso_path),
                    "image_sha256": digest,
                    "target_version": prov.TARGET_VERSION,
                },
            )

    def test_manifest_out_without_occurrence_id_fails_closed(self):
        digest = "f" * 64
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_path = tmp_path / "manifest.json"
            fake_result = {
                "iso_path": str(tmp_path / prov.ISO_NAME),
                "iso_sha256": digest,
                "target_version": prov.TARGET_VERSION,
                "admission": "HELD",
            }
            with mock.patch.object(prov, "provision_iso", return_value=fake_result):
                code, payload = self._run_main(
                    ["--dest-dir", str(tmp_path), "--manifest-out", str(manifest_path)]
                )
            self.assertEqual(code, 2)
            self.assertEqual(
                payload,
                {"error": "invalid_occurrence_id", "admission": "HELD"},
            )
            self.assertFalse(manifest_path.exists())


if __name__ == "__main__":
    unittest.main()
