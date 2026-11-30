import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import verify_guest_seed as check


class SeedVerifier(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wb-seed-contract-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.seed = self.root / "seed"
        self.seed.mkdir()
        (self.seed / "runtime").mkdir()
        self.nonce = "a" * 64
        self.expected = "b" * 64
        self.drained = "c" * 64
        for name in sorted(check.RUNTIME_MANDATORY):
            (self.seed / "runtime" / name).write_bytes(("synthetic " + name).encode())
        (self.seed / "winbot-api.zip").write_bytes(b"fixture bundle")
        (self.seed / "winbot-job-drain.test.exe").write_bytes(b"fixture native drain")
        self.expected = check.digest_bytes((self.seed / "winbot-api.zip").read_bytes())
        self.drained = check.digest_bytes((self.seed / "winbot-job-drain.test.exe").read_bytes())
        self.make_manifest()

    def make_manifest(self):
        files = {str(p.relative_to(self.seed)): check.digest_bytes(p.read_bytes())
                 for p in self.seed.rglob("*") if p.is_file() and p.name != "manifest.json"}
        data = {"schema": check.SCHEMA,
                "classification": "DATA_ONLY_NOT_LAUNCH_AUTHORITY",
                "nonce": self.nonce, "payload_sha256": self.expected,
                "drain_sha256": self.drained,
                "files": files, "desktop_control_accepted": False,
                "provider_accepted": False}
        self.data = data
        self.write_manifest()

    def write_manifest(self):
        (self.seed / "manifest.json").write_text(json.dumps(self.data, sort_keys=True))
        self.manifest_sha = check.digest_bytes((self.seed / "manifest.json").read_bytes())

    def verify(self, **changes):
        vals = dict(root=self.seed, expected_nonce=self.nonce,
                    expected_manifest_sha256=self.manifest_sha,
                    expected_payload_sha256=self.expected,
                    expected_drain_sha256=self.drained)
        vals.update(changes)
        return check.verify_seed(**vals)

    def test_positive_is_not_admission(self):
        result = self.verify()
        self.assertEqual(result["classification"], "SEED_INVENTORY_MATCHED_NOT_GUEST_PROOF")
        self.assertEqual(result["file_count"], 8)
        self.assertFalse(result["provider_accepted"])
        self.assertFalse(result["desktop_control_accepted"])
        self.assertFalse(result["guest_executed"])

    def test_expectations_immutable(self):
        for key in ("expected_nonce", "expected_manifest_sha256",
                    "expected_payload_sha256", "expected_drain_sha256"):
            with self.subTest(key=key), self.assertRaises(check.Refused):
                self.verify(**{key: "0" * 64})
        with self.assertRaises(check.Refused):
            self.verify(expected_nonce="short")

    def test_tampered_file_refused(self):
        (self.seed / "runtime" / "python.exe").write_bytes(b"malicious")
        with self.assertRaisesRegex(check.Refused, "FILE_DIGEST_MISMATCH"):
            self.verify()

    def test_extra_and_missing(self):
        extra = self.seed / "extra.bin"
        extra.write_text("extra")
        with self.assertRaisesRegex(check.Refused, "EXTRA_OR_MISSING_SEED_ENTRY"):
            self.verify()
        extra.unlink()
        (self.seed / "runtime" / "python312.dll").unlink()
        with self.assertRaisesRegex(check.Refused, "RUNTIME_LAYOUT_MISMATCH"):
            self.verify()

    def test_windows_case_collision(self):
        (self.seed / "runtime" / "Python.exe").write_text("case")
        with self.assertRaisesRegex(check.Refused, "WINDOWS_FILENAME_CASE_COLLISION"):
            self.verify()

    def test_symlinks_and_hardlinks_denied(self):
        destination = self.seed / "runtime" / "python.exe"
        copy = self.root / "other"
        copy.write_bytes(destination.read_bytes())
        destination.unlink()
        destination.symlink_to(copy)
        with self.assertRaises(check.Refused):
            self.verify()
        destination.unlink()
        destination.write_bytes(copy.read_bytes())
        os.link(destination, self.root / "hardlink")
        with self.assertRaises(check.Refused):
            self.verify()

    def test_overclaim_and_duplicate_key(self):
        self.data["provider_accepted"] = True
        self.write_manifest()
        with self.assertRaisesRegex(check.Refused, "UNSUPPORTED_MANIFEST_CAPABILITY_CLAIM"):
            self.verify()
        self.data["provider_accepted"] = False
        self.write_manifest()
        with (self.seed / "manifest.json").open("ab") as stream:
            stream.write(b"\n")
        self.manifest_sha = check.digest_bytes((self.seed / "manifest.json").read_bytes())
        # Trailing bytes are rejected by json.loads.
        with (self.seed / "manifest.json").open("ab") as stream:
            stream.write(b'{"nonce":"x"}')
        self.manifest_sha = check.digest_bytes((self.seed / "manifest.json").read_bytes())
        with self.assertRaisesRegex(check.Refused, "INVALID_MANIFEST_JSON"):
            self.verify()

    def test_duplicate_manifest_keys_rejected(self):
        path = self.seed / "manifest.json"
        raw = path.read_text()
        path.write_text(raw[:-1] + ',"nonce":"' + self.nonce + '"}')
        self.manifest_sha = check.digest_bytes(path.read_bytes())
        with self.assertRaisesRegex(check.Refused, "INVALID_MANIFEST_JSON"):
            self.verify()

    def test_invalid_filename_and_schema(self):
        (self.seed / "runtime" / "CON.txt").write_text("decoy")
        self.data["files"]["runtime/CON.txt"] = check.digest_bytes(b"decoy")
        self.write_manifest()
        with self.assertRaisesRegex(check.Refused, "INVALID_WINDOWS_RUNTIME_FILENAME|WINDOWS_FILENAME_CASE_COLLISION"):
            self.verify()

    def test_actual_cli_fail_closed(self):
        file = Path(check.__file__)
        cmd = [sys.executable, str(file), str(self.seed), self.nonce,
               self.manifest_sha, self.expected, self.drained]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["classification"], "SEED_INVENTORY_MATCHED_NOT_GUEST_PROOF")
        cmd[3] = "0" * 64
        neg = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(neg.returncode, 2)
        self.assertFalse(json.loads(neg.stdout)["provider_accepted"])


    def test_nonblocking_open_is_mandatory(self):
        with patch.object(check.os, "O_NONBLOCK", 0):
            with self.assertRaisesRegex(check.Refused, "LINUX_HOST_REQUIRED"):
                self.verify()

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "Linux FIFO negative")
    def test_fifo_at_expected_file_never_blocks_open(self):
        """Full verifier CLI must reject a FIFO before its first read/fstat."""
        for logical in ("manifest.json", "winbot-api.zip", "runtime/python.exe"):
            with self.subTest(logical=logical):
                target = self.seed / logical
                original = target.read_bytes()
                target.unlink()
                os.mkfifo(target, 0o600)
                try:
                    cmd = [sys.executable, str(Path(check.__file__)), str(self.seed),
                           self.nonce, self.manifest_sha, self.expected, self.drained]
                    # This timeout deliberately bounds any regression of O_NONBLOCK
                    # and ensures no hung verifier survives a failed assertion.
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, 2, (logical, result.stdout, result.stderr))
                    self.assertEqual(json.loads(result.stdout)["classification"],
                                     "UNOWNED_OR_UNBOUNDED_FILE")
                finally:
                    target.unlink()
                    target.write_bytes(original)



if __name__ == "__main__":
    unittest.main()
