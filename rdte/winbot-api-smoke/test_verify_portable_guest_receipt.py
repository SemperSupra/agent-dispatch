import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import verify_portable_guest_receipt as v


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.ids = ("a" * 64, "b" * 64, "c" * 64)
        self.receipt = dict(schema=v.SCHEMA, first_failure=None,
                            **dict(zip(v.IDENTITIES, self.ids)),
                            **dict.fromkeys(v.REQUIRED_TRUE, True),
                            **dict.fromkeys(v.REQUIRED_FALSE, False))

    def classify(self, receipt=None):
        return v.classify(json.dumps(self.receipt if receipt is None else receipt).encode(), *self.ids)

    def test_match_does_not_promote(self):
        self.assertEqual(self.classify(), "DIAGNOSTIC_RECEIPT_MATCHED_INDEPENDENT_EVIDENCE_REQUIRED")

    def test_each_identity_is_bound(self):
        for key in v.IDENTITIES:
            with self.subTest(key=key):
                self.assertEqual(self.classify(dict(self.receipt, **{key: "d" * 64})), "IDENTITY_MISMATCH")

    def test_missing_extra_or_wrong_schema(self):
        for key in v.FIELDS:
            with self.subTest(key=key):
                self.assertEqual(self.classify({k: val for k, val in self.receipt.items() if k != key}), "INVALID_RECEIPT_SCHEMA")
        self.assertEqual(self.classify(dict(self.receipt, extra=True)), "INVALID_RECEIPT_SCHEMA")
        self.assertEqual(self.classify(dict(self.receipt, schema="future")), "INVALID_RECEIPT_SCHEMA")

    def test_strict_booleans(self):
        for key in v.REQUIRED_TRUE:
            for bad in (False, 1, "true", None):
                self.assertEqual(self.classify(dict(self.receipt, **{key: bad})), "INCOMPLETE_DIAGNOSTICS")
        for key in v.REQUIRED_FALSE:
            for bad in (True, 0, "false", None):
                self.assertEqual(self.classify(dict(self.receipt, **{key: bad})), "OVERCLAIMED_CAPABILITY")

    def test_failure_even_if_positive_flags(self):
        for failure in ("TIMEOUT", "", False, {}):
            self.assertEqual(self.classify(dict(self.receipt, first_failure=failure)), "GUEST_REPORTED_FAILURE")

    def test_duplicate_and_nonfinite_rejected(self):
        raw = json.dumps(self.receipt).encode()
        self.assertEqual(v.classify(raw[:-1] + b', "nonce":"' + self.ids[0].encode() + b'"}', *self.ids), "INVALID_RECEIPT_JSON")
        self.assertEqual(v.classify(raw.replace(b'null', b'NaN'), *self.ids), "INVALID_RECEIPT_JSON")

    def test_malformed_and_oversized(self):
        for raw in (b"{", b"\xff", b"[" * 1500):
            self.assertEqual(v.classify(raw, *self.ids), "INVALID_RECEIPT_JSON")
        self.assertEqual(v.classify(b" " * (v.MAX_BYTES + 1), *self.ids), "INVALID_RECEIPT_SIZE")
        self.assertEqual(v.classify(b"", *self.ids), "INVALID_RECEIPT_SIZE")
        self.assertEqual(v.classify(b"{}", "invalid", *self.ids[1:]), "INVALID_EXPECTATION")

    def test_real_cli_exit_and_no_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            cmd = [sys.executable, str(Path(v.__file__).resolve()), str(path), *self.ids]
            path.write_text(json.dumps(self.receipt))
            if os.name == "nt":
                untrusted = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                self.assertEqual(untrusted.returncode, 2)
                cmd.append("--trusted-windows-host-receipt")
            good = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(good.returncode, 0)
            result = json.loads(good.stdout)
            self.assertFalse(result["desktop_control_accepted"])
            self.assertFalse(result["provider_accepted"])
            path.write_text(json.dumps(dict(self.receipt, provider_accepted=True)))
            bad = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 2)
            path.unlink()
            missing = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(missing.returncode, 2)


    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux provider custody")
    def test_cli_refuses_untrusted_file_object_and_ancestor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            borrowed = root / "borrowed.json"
            borrowed.write_text(json.dumps(self.receipt))
            fifo = root / "fifo.json"
            os.mkfifo(fifo)
            alias = root / "symlink.json"
            alias.symlink_to(borrowed)
            hard = root / "hardlink.json"
            os.link(borrowed, hard)
            real = root / "real"
            real.mkdir()
            (real / "receipt.json").write_text(json.dumps(self.receipt))
            parent_link = root / "parent-link"
            parent_link.symlink_to(real, target_is_directory=True)
            for path in (fifo, alias, hard, parent_link / "receipt.json", real):
                with self.subTest(path=path.name):
                    cmd = [sys.executable, str(Path(v.__file__)), str(path), *self.ids]
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(json.loads(result.stdout)["classification"], "UNREADABLE_RECEIPT")


if __name__ == "__main__":
    unittest.main()
