import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("archive_versions",
    Path(__file__).resolve().parents[1] / "scripts/fritz_archive_versions.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_bounded_stream(self):
        self.assertEqual(m.measure(io.BytesIO(b"abc")), (3, hashlib.sha256(b"abc").hexdigest()))
        with self.assertRaises(m.Refused):
            m.measure(io.BytesIO(b"abc"), limit=2)

    def inventory(self):
        return {"schema":m.SCHEMA, "source":m.BASE,
                "source_class":"THIRD_PARTY_ARCHIVE_CANDIDATE", "vendor_provenance":"NOT_ESTABLISHED",
                "product_admission":False, "payload_retained":False,
                "versions":[{"version":"08.25","filename":m.name("08.25"),
                            "status":"OBSERVED_CANDIDATE_BYTES","bytes":m.PIN_825[0],"sha256":m.PIN_825[1]}]}

    def test_pins_fail_closed(self):
        inv = self.inventory()
        self.assertEqual(m.pins(inv)["08.25"], m.PIN_825)
        inv["versions"][0]["sha256"] = "0"*64
        with self.assertRaises(m.Refused):
            m.pins(inv)

    def test_local_no_overwrite_and_repeat(self):
        payload=b"test"
        pin=(len(payload),hashlib.sha256(payload).hexdigest())
        def fake(version,sink,limit):
            sink.write(payload)
            return pin
        with tempfile.TemporaryDirectory() as d, patch.object(m,"fetch",side_effect=fake) as transfer:
            root=Path(d)
            file,status=m.acquire_local(root,"07.57",pin)
            self.assertEqual(status,"DOWNLOADED_AND_VERIFIED")
            self.assertEqual(m.acquire_local(root,"07.57",pin)[1],"VERIFIED_LOCAL_HIT")
            self.assertEqual(transfer.call_count,1)
            file.write_bytes(b"xxxx")
            with self.assertRaises(m.Refused):
                m.acquire_local(root,"07.57",pin)
            self.assertEqual(file.read_bytes(),b"xxxx")

    def test_bad_transfer_never_publishes(self):
        with tempfile.TemporaryDirectory() as d, patch.object(m,"fetch",return_value=(1,"x")):
            with self.assertRaises(m.Refused):
                m.acquire_local(Path(d),"07.57",(1,"y"))
            self.assertFalse((Path(d)/m.name("07.57")).exists())

    def test_public_runner_denies_acquisition(self):
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true"}), tempfile.TemporaryDirectory() as d:
            with self.assertRaises(m.Refused):
                m.acquire(Path(d),self.inventory(),["08.25"])

    def test_remote_duplicate_and_mismatch(self):
        with patch.object(m,"rclone_call",return_value=b'[{"Name":"FRITZ.Box_7590-08.25.image","Size":42393600},{"Name":"FRITZ.Box_7590-08.25.image","Size":42393600}]'):
            with self.assertRaises(m.Refused):
                m.remote_entries("private:folder","08.25")
        with patch.object(m,"remote_entries",return_value=[{"Size":1}]), tempfile.TemporaryDirectory() as d:
            with self.assertRaises(m.Refused):
                m.remote_verify("private:folder","08.25",m.PIN_825,Path(d))

    def test_remote_readback(self):
        payload=b"fixture"
        pin=(len(payload),hashlib.sha256(payload).hexdigest())
        def fake(args,stdout=None,timeout=180):
            stdout.write(payload)
        with tempfile.TemporaryDirectory() as d, patch.object(m,"remote_entries",return_value=[{"Size":len(payload)}]),patch.object(m,"rclone_call",side_effect=fake):
            self.assertTrue(m.remote_verify("private:folder","07.57",pin,Path(d)))
            with self.assertRaises(m.Refused):
                m.remote_verify("private:folder","07.57",(len(payload),"0"*64),Path(d))

if __name__=="__main__":
    unittest.main()
