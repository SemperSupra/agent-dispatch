import hashlib
import importlib.util
import io
from pathlib import Path
import time
import unittest
import urllib.error

spec=importlib.util.spec_from_file_location("probe",Path(__file__).resolve().parents[1]/"scripts/fritz_official_release_observe.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_exact_stream(self):
        self.assertEqual(m.observe_stream(io.BytesIO(b"abc"),3,10,time.monotonic()+5),
                         (3,hashlib.sha256(b"abc").hexdigest()))
    def test_short_overlong_and_expired(self):
        for data,n,deadline in [(b"ab",3,5),(b"abcd",3,5),(b"abc",3,-1)]:
            with self.assertRaises(m.Refused):
                m.observe_stream(io.BytesIO(data),n,10,time.monotonic()+deadline)
    def test_invalid_pin(self):
        for n in (True,0,11):
            with self.assertRaises(m.Refused):
                m.observe_stream(io.BytesIO(b"abc"),n,10,time.monotonic()+5)
    def test_http_redaction(self):
        def fail(*a,**kw):
            raise urllib.error.HTTPError(m.URL,404,"PRIVATE_MARKER",{},None)
        got=m.observe(fail)
        self.assertEqual(got["httpStatus"],404)
        self.assertIsNone(got["observedSha256"])
        self.assertNotIn("PRIVATE_MARKER",str(got))
    def test_redirect_refusal(self):
        with self.assertRaises(m.Refused):
            m.NoRedirect().redirect_request(None,None,302,"",{},"https://example.invalid")
    def test_not_product_admission(self):
        def fail(*a,**kw):
            raise urllib.error.URLError("PRIVATE_MARKER")
        got=m.observe(fail)
        self.assertFalse(got["productAdmission"])
        self.assertFalse(got["payloadRetained"])
        self.assertFalse(got["firmwareExecuted"])
        self.assertNotIn("PRIVATE_MARKER",str(got))
if __name__=="__main__":
    unittest.main()
