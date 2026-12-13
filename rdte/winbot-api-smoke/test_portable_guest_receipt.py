import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import portable_guest_receipt as w


class PortableGuestReceiptTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.payload = self.root / "payload.zip"
        with zipfile.ZipFile(self.payload, "w") as archive:
            archive.writestr("python/python.exe", "synthetic-not-executable")
            archive.writestr("api/run_smoke.py", "synthetic-not-executable")
            archive.writestr("python/python312._pth", "synthetic")
            archive.writestr("packages/example.py", "synthetic")
        self.drain = self.root / "drain.exe"
        self.drain.write_bytes(b"synthetic-not-executable")
        self.output = self.root / "receipt.json"
        self.args = [self.payload, w.sha256(self.payload), self.drain,
                     w.sha256(self.drain), "a" * 64, self.output]
        self.api = "\n".join(w.API_MARKERS)
        self.drain_output = ("    job_witness_windows_test.go:70: " + w.DRAIN_MARKER + "\n") * 3

    def receipt(self):
        return json.loads(self.output.read_text())

    def test_nonwindows_never_executes(self):
        with patch.object(w, "native_windows", return_value=False), patch.object(w, "run_probe") as probe:
            self.assertEqual(w.run(*self.args), 2)
            probe.assert_not_called()
        self.assertEqual(self.receipt()["first_failure"], "NOT_WINDOWS_AMD64")

    def test_hash_mismatch_never_executes(self):
        self.args[1] = "0" * 64
        with patch.object(w, "native_windows", return_value=True), patch.object(w, "run_probe") as probe:
            self.assertEqual(w.run(*self.args), 2)
            probe.assert_not_called()
        self.assertEqual(self.receipt()["first_failure"], "PAYLOAD_IDENTITY_MISMATCH")

    def test_exact_markers_and_copied_binary(self):
        with patch.object(w, "native_windows", return_value=True), patch.object(w, "run_probe", side_effect=[self.api, self.drain_output]) as probe:
            self.assertEqual(w.run(*self.args), 0)
            self.assertNotEqual(probe.call_args_list[1].args[0][0], str(self.drain))
        receipt = self.receipt()
        self.assertTrue(receipt["job_drain_pass"])
        self.assertTrue(receipt["api_process_stopped"])
        self.assertFalse(receipt["desktop_control_accepted"])
        self.assertFalse(receipt["provider_accepted"])

    def test_missing_stop_marker_rejected(self):
        with patch.object(w, "native_windows", return_value=True), patch.object(w, "run_probe", return_value=w.API_MARKERS[0]) as probe:
            self.assertEqual(w.run(*self.args), 2)
            self.assertEqual(probe.call_count, 1)
        self.assertFalse(self.receipt()["api_process_stopped"])

    def test_missing_drain_iteration_rejected(self):
        with patch.object(w, "native_windows", return_value=True), patch.object(w, "run_probe", side_effect=[self.api, self.drain_output.splitlines()[0]]):
            self.assertEqual(w.run(*self.args), 2)
        self.assertFalse(self.receipt()["job_drain_pass"])

    def test_nonce_and_existing_receipt_refused(self):
        self.args[4] = "invalid"
        with self.assertRaises(ValueError):
            w.run(*self.args)
        self.args[4] = "a" * 64
        self.output.write_text("old")
        with self.assertRaises(FileExistsError):
            w.run(*self.args)
        self.assertEqual(self.output.read_text(), "old")

    def test_markers_not_substring_or_duplicate(self):
        self.assertFalse(w.check_output("prefix " + w.API_MARKERS[0], [(w.API_MARKERS[0], 1)]))
        self.assertFalse(w.check_output((w.API_MARKERS[0] + "\n") * 2, [(w.API_MARKERS[0], 1)]))
        self.assertFalse(w.check_drain_output((w.DRAIN_MARKER + "\n") * 3))

    def test_hash_matched_unsafe_archive_never_executes(self):
        with zipfile.ZipFile(self.payload, "a") as archive:
            archive.writestr("api/CON.txt", "synthetic")
        self.args[1] = w.sha256(self.payload)
        with patch.object(w, "native_windows", return_value=True), patch.object(w, "run_probe") as probe:
            self.assertEqual(w.run(*self.args), 2)
            probe.assert_not_called()
        self.assertEqual(self.receipt()["first_failure"], "UNSAFE_WINDOWS_ZIP_PATH")
        self.assertFalse(self.receipt()["windows_guest_api_pass"])


if __name__ == "__main__":
    unittest.main()
