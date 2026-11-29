import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest import mock
import urllib.error

script = Path(__file__).resolve().parents[1] / "scripts" / "fritz_legacy_source_identity.py"
spec = importlib.util.spec_from_file_location("fritz_legacy_source_identity", script)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class StreamValidation(unittest.TestCase):
    def test_exact_bytes_match_without_creating_artifact(self):
        data = b"abc"
        got = probe.verify_stream(io.BytesIO(data), 3, hashlib.sha256(data).hexdigest())
        self.assertEqual(got, {"result": "CONTENT_IDENTITY_MATCH", "contentIdentityVerified": True})

    def test_mismatch_and_oversize_fail_closed(self):
        data = b"abcd"
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual(probe.verify_stream(io.BytesIO(data), 3, sha)["result"], "SIZE_MISMATCH")
        self.assertEqual(probe.verify_stream(io.BytesIO(data), 5, sha)["result"], "SIZE_MISMATCH")
        self.assertEqual(probe.verify_stream(io.BytesIO(data), 4, "0" * 64)["result"], "DIGEST_MISMATCH")

    def test_no_unknown_data_or_source_identity_can_be_admitted(self):
        self.assertEqual(probe.EXPECTED_BYTES, 42393600)
        self.assertEqual(probe.EXPECTED_SHA256, "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d")
        with self.assertRaises(ValueError):
            probe.verify_stream(io.StringIO("secret"), 3, "0" * 64)
        with self.assertRaises(ValueError):
            probe.verify_stream(io.BytesIO(b""), 0, "0" * 64)

    def test_transport_error_is_redacted(self):
        def fail(*a, **kw):
            raise urllib.error.URLError("SECRET-ENDPOINT-AND-CREDENTIAL")
        got = probe.acquire_and_verify(opener=fail)
        self.assertEqual(got, {"result": "TRANSPORT_ERROR", "contentIdentityVerified": False})
        self.assertNotIn("SECRET", str(got))

    def test_http_error_returns_only_numeric_status(self):
        def fail(*a, **kw):
            raise urllib.error.HTTPError(probe.SOURCE_URL, 404, "secret", {}, None)
        got = probe.acquire_and_verify(opener=fail)
        self.assertEqual(got, {"result": "HTTP_ERROR", "contentIdentityVerified": False, "httpStatus": 404})
        self.assertNotIn(probe.SOURCE_URL, str(got))


if __name__ == "__main__":
    unittest.main()
