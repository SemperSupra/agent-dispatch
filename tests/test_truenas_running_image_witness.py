"""Owned, read-only host process fixture: no QEMU boot, guest or network."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import truenas_running_image_witness as witness


class RunningImageWitnessTests(unittest.TestCase):
    def setUp(self):
        path = shutil.which("sleep")
        if not path:
            self.skipTest("local sleep process fixture unavailable")
        self.path = str(Path(path).resolve())
        self.process = subprocess.Popen([self.path, "30"], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(self.path, "rb") as stream:
            image = hashlib.file_digest(stream, "sha256").hexdigest()
        self.selection = {
            "schema": "truenas-outer-qemu-selection/v1",
            "profile": "stock", "source": "runner-system-package",
            "runtime_profile_admitted": True,
            "guest_execution_observed": False,
            "cre_instrumentation_qualified": False,
            "executable": self.path, "executable_sha256": image,
        }

    def tearDown(self):
        if getattr(self, "process", None) is not None:
            self.process.terminate() if self.process.poll() is None else None
            self.process.wait(timeout=5)

    def test_exact_owned_image_positive_is_not_native(self):
        report = witness.inspect_owned_process(self.process.pid, self.selection, os.getuid())
        self.assertEqual(report["classification"], "RUNNING_IMAGE_CONSISTENT_NOT_ADMITTED")
        self.assertTrue(report["running_image_matches_requested"])
        self.assertFalse(report["guest_boot_observed"])
        self.assertFalse(report["kvm_effect_observed"])
        self.assertFalse(report["native_admission_inferred"])
        self.assertFalse(report["cleanup_or_retirement_proven"])

    def test_no_private_process_surface_in_receipt(self):
        report = witness.inspect_owned_process(self.process.pid, self.selection, os.getuid())
        for field in ("pid", "command", "cmdline", "argv", "env", "exe", "executable", "owner_uid"):
            self.assertNotIn(field, report)

    def test_binary_sha_mismatch_refused(self):
        spec = {**self.selection, "executable_sha256": "a" * 64}
        with self.assertRaisesRegex(witness.WitnessError, "RUNNING_IMAGE_MISMATCH"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_executable_inode_mismatch_refused(self):
        other = shutil.which("true")
        if other is None:
            self.skipTest("true binary missing")
        spec = {**self.selection, "executable": str(Path(other).resolve())}
        with self.assertRaisesRegex(witness.WitnessError, "RUNNING_IMAGE_MISMATCH"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_wrong_owner_refused(self):
        with self.assertRaisesRegex(witness.WitnessError, "PROCESS_OWNER_REFUSED"):
            witness.inspect_owned_process(self.process.pid, self.selection, os.getuid() + 1)

    def test_false_profile_admission_refused(self):
        spec = {**self.selection, "runtime_profile_admitted": False}
        with self.assertRaisesRegex(witness.WitnessError, "PROFILE_NOT_ADMITTED"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_unqualified_cre_refused(self):
        spec = {**self.selection, "profile": "qemu-cre"}
        with self.assertRaisesRegex(witness.WitnessError, "PROFILE_NOT_ADMITTED"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_source_mismatch_refused(self):
        spec = {**self.selection, "source": "unreviewed"}
        with self.assertRaisesRegex(witness.WitnessError, "PROFILE_NOT_ADMITTED"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_invalid_hash_type_refused(self):
        spec = {**self.selection, "executable_sha256": "A" * 64}
        with self.assertRaisesRegex(witness.WitnessError, "PROFILE_NOT_ADMITTED"):
            witness.inspect_owned_process(self.process.pid, spec, os.getuid())

    def test_process_reuse_or_restart_refused(self):
        with patch.object(witness, "read_start_ticks", side_effect=[100, 101]):
            with self.assertRaisesRegex(witness.WitnessError, "PROCESS_RESTARTED_OR_REUSED"):
                witness.inspect_owned_process(self.process.pid, self.selection, os.getuid())

    def test_gone_process_refused(self):
        self.process.terminate()
        self.process.wait(timeout=5)
        with self.assertRaisesRegex(witness.WitnessError, "PROCESS_UNAVAILABLE"):
            witness.inspect_owned_process(self.process.pid, self.selection, os.getuid())

    def test_invalid_pid_and_uid_refused(self):
        for pid in (True, 0, -1, "123"):
            with self.subTest(pid=pid):
                with self.assertRaisesRegex(witness.WitnessError, "PROCESS_BINDING_REFUSED"):
                    witness.inspect_owned_process(pid, self.selection, os.getuid())
        for uid in (True, -1, "0"):
            with self.subTest(uid=uid):
                with self.assertRaisesRegex(witness.WitnessError, "PROCESS_BINDING_REFUSED"):
                    witness.inspect_owned_process(self.process.pid, self.selection, uid)

    def test_synthetic_proc_name_with_parentheses(self):
        raw = b"999 (strange ) child) S " + (b"0 " * 18) + b"123456 0"
        self.assertEqual(witness.parse_stat(raw, 999), 123456)

    def test_truncated_stat_and_zombie_refused(self):
        with self.assertRaisesRegex(witness.WitnessError, "STAT_SHAPE_REFUSED"):
            witness.parse_stat(b"999 (child) S 0", 999)
        with self.assertRaisesRegex(witness.WitnessError, "PROCESS_NOT_RUNNING"):
            witness.parse_stat(b"999 (child) Z " + (b"0 " * 18) + b"1234 0", 999)
        with self.assertRaisesRegex(witness.WitnessError, "STAT_UNAVAILABLE"):
            witness.parse_stat(b"A" * (witness.MAX_PROC_STAT_BYTES + 1), 999)

    def test_synthetic_oversized_executable_refused(self):
        with tempfile.TemporaryFile() as temp:
            temp.truncate(witness.MAX_IMAGE_BYTES + 1)
            with self.assertRaisesRegex(witness.WitnessError, "EXECUTABLE_SIZE_REFUSED"):
                witness.hash_fd(temp.fileno())


if __name__ == "__main__":
    unittest.main()
