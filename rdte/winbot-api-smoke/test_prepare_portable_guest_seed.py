import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import prepare_portable_guest_seed as seed


class SeedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payload = self.root / "source.zip"
        self.drain = self.root / "source.exe"
        self.output = self.root / "seed"
        self.entries = {"python/" + name: ("synthetic-" + name).encode()
                        for name in seed.REQUIRED_RUNTIME}
        self.entries.update({"api/run_smoke.py": b"synthetic",
                             "packages/example.py": b"synthetic"})
        self.rebuild()
        self.drain.write_bytes(b"not executable")

    def rebuild(self):
        with zipfile.ZipFile(self.payload, "w") as archive:
            for name, data in self.entries.items():
                archive.writestr(name, data)

    def args(self):
        return [self.payload, seed.digest(self.payload), self.drain,
                seed.digest(self.drain), "a" * 64, self.output]

    def test_stage_binds_exact_files_and_is_data_only(self):
        result = seed.stage(*self.args())
        self.assertEqual(result, json.loads((self.output / "manifest.json").read_text()))
        self.assertEqual(result["classification"], "DATA_ONLY_NOT_LAUNCH_AUTHORITY")
        self.assertFalse(result["provider_accepted"])
        self.assertFalse(result["desktop_control_accepted"])
        self.assertEqual((self.output / "winbot-api.zip").read_bytes(), self.payload.read_bytes())
        self.assertEqual((self.output / "winbot-job-drain.test.exe").read_bytes(), self.drain.read_bytes())
        self.assertEqual((self.output / "runtime/python312._pth").read_bytes(), seed.BOOTSTRAP_PTH)
        self.assertFalse((self.output / "api").exists())
        self.assertFalse((self.output / "packages").exists())
        self.assertFalse((self.output / "autorun.inf").exists())
        observed = {p.relative_to(self.output).as_posix(): seed.digest(p)
                    for p in self.output.rglob("*") if p.is_file() and p.name != "manifest.json"}
        self.assertEqual(result["files"], observed)
        for helper, expected in seed.HELPERS.items():
            self.assertEqual(observed["runtime/" + helper], expected)

    def test_bad_hash_and_nonce_leave_no_seed(self):
        for pos in (1, 3, 4):
            args = self.args()
            args[pos] = "invalid" if pos == 4 else "0" * 64
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                seed.stage(*args)
            self.assertFalse(self.output.exists())

    def test_existing_destination_preserved(self):
        self.output.mkdir()
        marker = self.output / "old"
        marker.write_text("preserve")
        with self.assertRaises(FileExistsError):
            seed.stage(*self.args())
        self.assertEqual(marker.read_text(), "preserve")

    def test_hash_matched_archive_still_needs_safe_layout(self):
        for extra in ("python/Portable_Guest_Receipt.py", "python/subdir/file.dll", "api/CON.txt"):
            self.entries[extra] = b"decoy"
            self.rebuild()
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                seed.stage(*self.args())
            self.assertFalse(self.output.exists())
            del self.entries[extra]

    def test_runtime_incomplete(self):
        del self.entries["python/python312.dll"]
        self.rebuild()
        with self.assertRaisesRegex(ValueError, "SEED_RUNTIME_INCOMPLETE"):
            seed.stage(*self.args())
        self.assertFalse(self.output.exists())

    def test_helper_drift_and_size_limit(self):
        with patch.dict(seed.HELPERS, {"portable_guest_receipt.py": "0" * 64}):
            with self.assertRaisesRegex(ValueError, "SEED_SOURCE_DIGEST_MISMATCH"):
                seed.stage(*self.args())
        self.assertFalse(self.output.exists())
        with patch.object(seed, "MAX_DRAIN_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "SEED_SOURCE_NOT_BOUNDED_REGULAR_FILE"):
                seed.stage(*self.args())
        self.assertFalse(self.output.exists())


    def test_windows_crlf_checkout_canonicalizes_only_to_pinned_source(self):
        source_dir = self.root / "windows-source"
        source_dir.mkdir()
        for name, expected in seed.HELPERS.items():
            canonical = (seed.SOURCE / name).read_bytes()
            self.assertEqual(seed.hashlib.sha256(canonical).hexdigest(), expected)
            self.assertNotIn(b"\r\n", canonical)
            (source_dir / name).write_bytes(canonical.replace(b"\n", b"\r\n"))
        with patch.object(seed, "SOURCE", source_dir):
            stage_receipt = seed.stage(*self.args())
        for name, expected in seed.HELPERS.items():
            actual = (self.output / "runtime" / name).read_bytes()
            self.assertEqual(seed.hashlib.sha256(actual).hexdigest(), expected)
            self.assertNotIn(b"\r\n", actual)
            self.assertEqual(stage_receipt["files"]["runtime/" + name], expected)

        # Digest pin, not newline tolerance, remains the admission authority.
        helper = source_dir / "portable_guest_receipt.py"
        helper.write_bytes(helper.read_bytes() + b"# an unreviewed source change\r\n")
        second = self.args()
        second[-1] = self.root / "mutated-seed"
        with patch.object(seed, "SOURCE", source_dir):
            with self.assertRaisesRegex(ValueError, "SEED_SOURCE_DIGEST_MISMATCH"):
                seed.stage(*second)
        self.assertFalse(second[-1].exists())


    def test_symlink_input_refused(self):
        alias = self.root / "alias.zip"
        alias.symlink_to(self.payload)
        args = self.args()
        args[0] = alias
        with self.assertRaisesRegex(ValueError, "SEED_SOURCE_NOT_BOUNDED_REGULAR_FILE"):
            seed.stage(*args)
        self.assertFalse(self.output.exists())

    def test_actual_cli(self):
        result = subprocess.run([sys.executable, str(Path(seed.__file__).resolve()),
                                 *(str(arg) for arg in self.args())],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WINBOT_DIAGNOSTIC_SEED_STAGED_NOT_EXECUTED", result.stdout)
        self.assertTrue((self.output / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
