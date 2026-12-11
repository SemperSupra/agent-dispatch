import copy
import pathlib
import sys
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"scripts"))
import truenas_session_garm_memory as m
from truenas_session_garm_census import VERSION, PROVIDER, FOUNDRY_REF, SYSTEM_VERSION
from truenas_session_manifest import SessionError


class GarmMemoryTests(unittest.TestCase):
    def setUp(self):
        self.b={"session_id":"fixture-session","capsule_id":"fixture-garm",
                "manifest_sha256":"a"*64,"provider":PROVIDER,"target_version":VERSION,
                "foundry_commit":FOUNDRY_REF,"guest_identity_sha256":"b"*64,
                "boot_identity_sha256":"c"*64,"pool_identity_sha256":"d"*64}
        self.i={"version":SYSTEM_VERSION,"guest_identity_sha256":"b"*64,
                "boot_identity_sha256":"c"*64,"guest_installed_memory_bytes":8*2**30}
        self.e={"collection":m.COLLECTION,"msg":"added","fields":{
            "failed_to_connect":False,"memory":{"physical_memory_total":8*2**30,
            "physical_memory_available":3*2**30},"secret":"SYNTHETIC_IGNORED_MARKER"}}

    def run_projection(self,**kw):
        args={"binding":self.b,"identity_before":self.i,"identity_after":self.i,
              "envelope":self.e,"acknowledged_ns":1,"delivered_ns":2,"finished_ns":3,
              "max_delivery_ns":10}
        args.update(kw)
        return m.project(**args)

    def test_exact_target_positive_is_not_admission(self):
        result=self.run_projection()
        self.assertEqual(result["guest_available_memory_bytes"],3*2**30)
        self.assertEqual((result["acknowledged_monotonic_ns"],result["delivered_monotonic_ns"],result["finished_monotonic_ns"]),(1,2,3))
        self.assertNotIn("SYNTHETIC_IGNORED_MARKER",str(result))
        for key in ("source_sample_age_proven","continuous_peak_observed","source_custody_attested",
                    "resource_admission_inferred","native_launch_authorized"):
            self.assertIs(result[key],False)

    def test_missing_failed_default_zero_and_wrong_type(self):
        for value in (0,-1,None,False,1.0,9*2**30):
            e=copy.deepcopy(self.e);e["fields"]["memory"]["physical_memory_available"]=value
            with self.subTest(value=value),self.assertRaises(SessionError):
                self.run_projection(envelope=e)
        e=copy.deepcopy(self.e);del e["fields"]["memory"]["physical_memory_available"]
        with self.assertRaises(SessionError):self.run_projection(envelope=e)
        for flag in (None,True,0):
            e=copy.deepcopy(self.e);e["fields"]["failed_to_connect"]=flag
            with self.assertRaises(SessionError):self.run_projection(envelope=e)

    def test_wrong_total_or_boot_or_target(self):
        for field,value in (("version","TrueNAS-26.0.0-BETA.3"),
                            ("boot_identity_sha256","e"*64),("guest_installed_memory_bytes",True)):
            with self.subTest(field=field),self.assertRaises(SessionError):
                self.run_projection(identity_after={**self.i,field:value})
        e=copy.deepcopy(self.e);e["fields"]["memory"]["physical_memory_total"]=10*2**30
        with self.assertRaises(SessionError):self.run_projection(envelope=e)

    def test_wrong_event_and_time_budget(self):
        for changes in ({"collection":"other"},{"msg":"changed"}):
            with self.assertRaises(SessionError):self.run_projection(envelope={**self.e,**changes})
        for changes in ({"delivered_ns":1},{"finished_ns":11,"max_delivery_ns":9},
                        {"acknowledged_ns":True},{"max_delivery_ns":31*10**9}):
            with self.assertRaises(SessionError):self.run_projection(**changes)


if __name__=="__main__":unittest.main()
