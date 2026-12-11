"""Cross-repository source-only test of the actual mocked product producer.

The original public archive and public successor files are pinned. The attempt,
clock, census, and memory samples are synthetic. No network or guest calls are
made by the test. The pure join must never yield a session continuation.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import truenas_session_garm_join as j
import truenas_session_garm_memory as m
from truenas_session_garm_preparation import SOURCE_DIR, SOURCE_BLOBS, exact_file
from truenas_session_garm_census import SYSTEM_VERSION
from truenas_session_manifest import SessionError
from truenas_session_state import decide_after_capsule
from test_truenas_session_garm_census import CensusTests as CensusFixture


class JoinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        foundry=Path(os.environ["GARM_FOUNDRY_SOURCE"])
        for name, blob in SOURCE_BLOBS.items():
            exact_file(foundry/SOURCE_DIR/name,blob)
        exact_file(foundry/"tools/rdte/test_garm_f0f5_exact_mock_lifecycle.py",
                   "ffcbb5cdd4987f43c939877bf7d447bfa7305c91")
        sys.path.insert(0,str(foundry/"tools/rdte"))
        import test_garm_f0f5_exact_mock_lifecycle as actual
        cls.gate=staticmethod(actual.obs.receipt_gate)
        fixture=actual.ExactMockLifecycle()
        rc, cls.product, events=fixture.run_case()
        assert rc==0 and events.count("app.create")==2 and events.count("app.delete")==2
        rc,cls.failure,_=fixture.run_case("final_stat_denied")
        assert rc==2

    def setUp(self):
        c=CensusFixture();c.setUp()
        self.attempt={"schema":j.SCHEMA,"attempt_id_sha256":"e"*64,
            "clock_domain_sha256":"f"*64,"binding":c.binding,
            "control_archive_sha256":j.CONTROL["archive_sha256"],
            "product_source_commit":j.FOUNDRY_SUCCESSOR,
            "operation_started_ns":100,"operation_finished_ns":200,
            "limits":{"max_sample_ns":10,"max_gap_ns":40,"max_delivery_ns":10,
                      "min_storage_bytes":2**30,"min_guest_memory_bytes":2**30}}
        ident={"version":SYSTEM_VERSION,"guest_identity_sha256":c.binding["guest_identity_sha256"],
               "boot_identity_sha256":c.binding["boot_identity_sha256"],
               "guest_installed_memory_bytes":8*2**30}
        e={"collection":m.COLLECTION,"msg":"added","fields":{"failed_to_connect":False,
            "memory":{"physical_memory_total":8*2**30,"physical_memory_available":3*2**30}}}
        self.p={"product":copy.deepcopy(self.product),"baseline":c.capture(10),
                "before":c.capture(80),"after":c.capture(220),
                "memory_before":m.project(c.binding,ident,ident,e,acknowledged_ns=85,
                    delivered_ns=86,finished_ns=87,max_delivery_ns=10),
                "memory_after":m.project(c.binding,ident,ident,e,acknowledged_ns=205,
                    delivered_ns=206,finished_ns=207,max_delivery_ns=10)}
        times={"product":(100,200),"baseline":(10,11),"before":(80,81),
               "after":(220,221),"memory_before":(85,87),"memory_after":(205,207)}
        self.raw={};self.index={}
        for role,packet in self.p.items():
            data=self.encode(packet)
            self.raw[role]=data
            self.index[role]={"role":role,"attempt_sha256":j.attempt_digest(self.attempt),
                "producer_git_blob":j.ROLES[role],"payload_sha256":hashlib.sha256(data).hexdigest(),
                "started_monotonic_ns":times[role][0],"finished_monotonic_ns":times[role][1]}

    @staticmethod
    def encode(packet):
        return json.dumps(packet,sort_keys=True,separators=(",",":")).encode()

    def replace(self,role,packet):
        self.raw[role]=self.encode(packet)
        self.index[role]["payload_sha256"]=hashlib.sha256(self.raw[role]).hexdigest()

    def evaluate(self):
        return j.evaluate(self.attempt,self.index,self.raw,product_gate=self.gate)

    def test_actual_mock_producer_and_observation_join_is_held(self):
        r=self.evaluate()
        self.assertEqual(r["classification"],"PARTIAL_EVIDENCE_CONSISTENT_NOT_ADMITTED")
        self.assertTrue(r["product_phase_consistent"])
        for field in ("native_execution_proven","native_launch_authorized","release_authority",
                      "full_cleanup_proven","resource_guardrail_proven","source_custody_attested"):
            self.assertIs(r[field],False)
        self.assertFalse(decide_after_capsule(j.held_outcome("fixture-garm")).continue_mutation)

    def test_actual_product_failure_never_joined(self):
        self.replace("product",self.failure)
        with self.assertRaisesRegex(SessionError,"PRODUCT_UNVERIFIED"):self.evaluate()

    def test_changed_phase_cannot_be_laundered_by_rehash(self):
        self.p["product"]["f4"]["second_plan_action"]="UPDATE"
        self.replace("product",self.p["product"])
        with self.assertRaisesRegex(SessionError,"PRODUCT_UNVERIFIED"):self.evaluate()

    def test_cross_attempt_and_clock_replay(self):
        for key in ("attempt_id_sha256","clock_domain_sha256"):
            old=self.attempt[key];self.attempt[key]="1"*64
            with self.subTest(key=key),self.assertRaisesRegex(SessionError,"CAPTURE_IDENTITY_UNVERIFIED"):
                self.evaluate()
            self.attempt[key]=old

    def test_wrong_role_and_producer(self):
        for field,value in (("role","after"),("producer_git_blob","1"*40)):
            old=self.index["before"][field];self.index["before"][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(SessionError,"CAPTURE_IDENTITY_UNVERIFIED"):
                self.evaluate()
            self.index["before"][field]=old

    def test_byte_tamper_missing_role_and_duplicate_receipt(self):
        old=self.raw["product"];self.raw["product"]=old+b" "
        with self.assertRaisesRegex(SessionError,"CAPTURE_BYTES_UNVERIFIED"):self.evaluate()
        self.raw["product"]=old
        del self.raw["memory_after"]
        with self.assertRaisesRegex(SessionError,"ROLE_INVENTORY_UNVERIFIED"):self.evaluate()
        self.raw["memory_after"]=self.raw["memory_before"]
        self.index["memory_after"]["payload_sha256"]=self.index["memory_before"]["payload_sha256"]
        with self.assertRaisesRegex(SessionError,"DUPLICATE_CAPTURE"):self.evaluate()

    def test_duplicate_json_and_nonfinite_rejected(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e999}',b'[]',b'{}'+b' '*65536):
            self.raw["product"]=raw;self.index["product"]["payload_sha256"]=hashlib.sha256(raw).hexdigest()
            with self.subTest(raw=raw[:30]),self.assertRaises(SessionError):self.evaluate()

    def test_rehashed_wrong_guest_and_dirty_census(self):
        before=self.p["before"]
        self.replace("before",{**before,"boot_identity_sha256":"9"*64})
        with self.assertRaises(SessionError):self.evaluate()
        self.replace("before",{**before,"active_job_counts":[1,0]})
        with self.assertRaisesRegex(SessionError,"SCOPED_CENSUS_REFUSED"):self.evaluate()

    def test_memory_receipt_chronology_and_scope(self):
        before=self.p["memory_before"]
        for field,value in (("delivered_monotonic_ns",100),("source_sample_age_proven",True),
                            ("guest_available_memory_bytes",True),("binding_sha256","9"*64),
                            ("guest_installed_memory_bytes",10*2**30)):
            self.replace("memory_before",{**before,field:value})
            with self.subTest(field=field),self.assertRaises(SessionError):self.evaluate()

    def test_memory_must_bracket_product(self):
        packet={**self.p["memory_after"],"acknowledged_monotonic_ns":105,
                "delivered_monotonic_ns":106,"finished_monotonic_ns":107}
        self.replace("memory_after",packet)
        self.index["memory_after"].update(started_monotonic_ns=105,finished_monotonic_ns=107)
        with self.assertRaisesRegex(SessionError,"MEMORY_PHASE_UNVERIFIED"):self.evaluate()

    def test_low_reported_memory_refuses(self):
        self.replace("memory_after",{**self.p["memory_after"],"guest_available_memory_bytes":1})
        with self.assertRaisesRegex(SessionError,"REPORTED_MEMORY_FLOOR_REFUSED"):self.evaluate()

    def test_empty_or_overlong_attempt_refuses(self):
        self.attempt["operation_finished_ns"]=100
        with self.assertRaises(SessionError):self.evaluate()

    def test_legacy_generic_state_never_continues(self):
        outcome=j.held_outcome("fixture-garm")
        self.assertFalse(outcome.cleanup_satisfied)
        self.assertFalse(outcome.authority_satisfied)
        self.assertFalse(outcome.resource_guardrail_satisfied)
        self.assertFalse(decide_after_capsule(outcome).continue_mutation)


if __name__=="__main__":unittest.main()
