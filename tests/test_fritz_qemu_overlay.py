import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import hashlib
import os
import subprocess

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "fritz_qemu_overlay.py"
spec = importlib.util.spec_from_file_location("fritz_overlay", SCRIPT)
overlay = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(overlay)


class OverlayTests(unittest.TestCase):
    def test_destination_must_be_under_opt_supra(self):
        with self.assertRaises(ValueError):
            overlay.validate_guest_destination("/etc/rc.local")
        self.assertEqual(
            str(overlay.validate_guest_destination("/opt/supra/bin/x")),
            "/opt/supra/bin/x",
        )

    def test_parent_traversal_rejected(self):
        with self.assertRaises(ValueError):
            overlay.validate_guest_destination("/opt/supra/../etc/passwd")

    def test_canonical_manifest_hash_stable(self):
        a = {"b": 2, "a": 1}
        b = {"a": 1, "b": 2}
        self.assertEqual(overlay.canonical_sha256(a), overlay.canonical_sha256(b))

    def test_apply_refuses_stock_path_replacement(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "root"
            repo = pathlib.Path(td) / "repo"
            (root / "opt/supra/bin").mkdir(parents=True)
            (repo / "fixtures").mkdir(parents=True)
            (root / "opt/supra/bin/x").write_text("stock")
            (repo / "fixtures/x").write_text("new")
            manifest = {
                "operations": [{
                    "op": "copy_public_file",
                    "source": "fixtures/x",
                    "destination": "/opt/supra/bin/x",
                    "mode": "0755",
                    "requireDestinationAbsent": True,
                }]
            }
            with self.assertRaises(RuntimeError):
                overlay.apply_overlay(root, manifest, repo)

    def test_load_manifest_requires_no_semantic_change(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "m.json"
            p.write_text(json.dumps({
                "schemaVersion": 1,
                "semantics": {"stockSemanticsExpectedToChange": True},
                "operations": [{
                    "op": "copy_public_file",
                    "source": "fixtures/x",
                    "destination": "/opt/supra/bin/x",
                    "mode": "0755",
                    "requireDestinationAbsent": True,
                }],
            }))
            with self.assertRaises(ValueError):
                overlay.load_manifest(p)

    def test_stage_failure_cannot_disclose_exception_message(self):
        def fail():
            raise RuntimeError("secret internal exception message")
        with self.assertRaises(overlay.StageFailure) as ctx:
            overlay.checked("download", fail)
        self.assertEqual(ctx.exception.stage, "download")
        self.assertEqual(ctx.exception.reason, "RuntimeError")
        self.assertNotIn("secret", str(ctx.exception))
        with self.assertRaises(overlay.StageFailure) as ctx:
            overlay.checked("unlisted", fail)
        self.assertEqual(ctx.exception.stage, "unknown")


class ExactAcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.payload = b"source-known synthetic firmware"
        self.source = self.root / "source.image"
        self.source.write_bytes(self.payload)
        self.dest = self.root / "staging" / "firmware.image"
        self.pin = {"expected_size": len(self.payload),
                    "expected_sha256": hashlib.sha256(self.payload).hexdigest()}
        self.base = overlay.base

    def test_offline_exact_input_and_idempotent_reuse(self):
        with patch.object(self.base, "_run", side_effect=AssertionError("network forbidden")):
            a = self.base.acquire_exact(self.dest, local_file=self.source, **self.pin)
            b = self.base.acquire_exact(self.dest, local_file=self.source, **self.pin)
        self.assertEqual(a, b)
        self.assertEqual(self.dest.read_bytes(), self.payload)
        self.assertEqual(self.source.read_bytes(), self.payload)
        self.assertEqual(set(a), {"bytes", "sha256"})

    def test_wrong_size_and_digest_do_not_replace_verified_staging(self):
        self.base.acquire_exact(self.dest, local_file=self.source, **self.pin)
        for data, error in [(b"wrong", self.base.FirmwareSizeMismatch),
                            (b"x" * len(self.payload), self.base.FirmwareDigestMismatch)]:
            self.source.write_bytes(data)
            with self.assertRaises(error):
                self.base.acquire_exact(self.dest, local_file=self.source, **self.pin)
            self.assertEqual(self.dest.read_bytes(), self.payload)
        self.assertEqual(list(self.dest.parent.glob(".firmware-stage-*")), [])

    def test_missing_symlink_and_same_file_refused_without_network(self):
        with patch.object(self.base, "_run", side_effect=AssertionError("network forbidden")):
            with self.assertRaises(self.base.FirmwareInputUnavailable):
                self.base.acquire_exact(self.dest, local_file=self.root / "missing", **self.pin)
            link = self.root / "alias"
            link.symlink_to(self.source)
            with self.assertRaises(self.base.FirmwareInputRejected):
                self.base.acquire_exact(self.dest, local_file=link, **self.pin)
            with self.assertRaises(self.base.FirmwareInputRejected):
                self.base.acquire_exact(self.source, local_file=self.source, **self.pin)
        self.assertFalse(self.dest.exists())

    def test_no_input_or_ambiguous_input_refused(self):
        for args in ({}, {"url": "https://example.invalid/file", "local_file": self.source}):
            with self.assertRaises(self.base.FirmwareInputRejected):
                self.base.acquire_exact(self.dest, **self.pin, **args)

    def test_nonregular_fifo_refused_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO unavailable")
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(self.base.FirmwareInputRejected):
            self.base.acquire_exact(self.dest, local_file=fifo, **self.pin)

    def test_http_status_and_transport_classifications(self):
        for status, code, error in [
            ("404", 22, self.base.FirmwareHTTPNotFound),
            ("403", 22, self.base.FirmwareHTTPFailure),
            ("000", 6, self.base.FirmwareTransportFailure),
            ("200", 63, self.base.FirmwareSizeMismatch),
            ("206", 0, self.base.FirmwareHTTPFailure),
        ]:
            with patch.object(self.base.shutil, "which", return_value="curl"), \
                 patch.object(self.base, "_run", return_value=subprocess.CompletedProcess([], code, status, "private response")):
                with self.assertRaises(error) as raised:
                    self.base.acquire_exact(self.dest, url="https://example.invalid/image", **self.pin)
                self.assertNotIn("private", str(raised.exception))
                self.assertFalse(self.dest.exists())

    def test_http_exact_body_and_bad_body(self):
        def fake_download(argv, *, timeout):
            pathlib.Path(argv[argv.index("--output") + 1]).write_bytes(self.payload)
            return subprocess.CompletedProcess(argv, 0, "200", "")
        with patch.object(self.base.shutil, "which", return_value="curl"), patch.object(self.base, "_run", side_effect=fake_download):
            self.base.acquire_exact(self.dest, url="https://example.invalid/image", **self.pin)
        self.assertEqual(self.dest.read_bytes(), self.payload)
        with patch.object(self.base, "_run", side_effect=AssertionError("network forbidden")):
            with self.assertRaises(self.base.FirmwareInputRejected):
                self.base.acquire_exact(self.dest, url="https://user:pass@example.invalid/image", **self.pin)

    def test_typed_failure_keeps_bounded_reason(self):
        def fail():
            raise self.base.FirmwareHTTPNotFound("private source path")
        with self.assertRaises(overlay.StageFailure) as ctx:
            overlay.checked("download", fail)
        self.assertEqual(ctx.exception.reason, "FirmwareHTTPNotFound")
        self.assertNotIn("private", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
