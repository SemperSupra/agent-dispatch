import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

SRC=Path(__file__).with_name("custody.py")
spec=importlib.util.spec_from_file_location("r7e_custody",SRC)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def frozen():
    return m.freeze(trial_id="sealed-001",source_commit="a"*40,
        requirement="When an input is invalid, reject with a typed error.",
        answer={"expected":"DENY","rule":"A type mismatch must be refused."},
        nonce=b"n"*32,budget_ms=30000)
def assess(record=None,**change):
    fields=dict(selector_id="selector-01",oracle_id="oracle-01",treatment_id="treatment-01",
        assessor_id="assessor-01",
        proposed_result={"trial_id":"sealed-001","observed":"DENY"},
        claimed_elapsed_ms=1200,claimed_review_ms=None,
        provider_evidence={"source":"synthetic-fixture","verified":False})
    fields.update(change)
    return m.assess_protocol(record or frozen(),**fields)

class CustodyTests(unittest.TestCase):
    def test_role_views_are_minimal_and_strict(self):
        r=frozen()
        for role in m.ROLES:
            data=m.view(r,role)
            result=m.validate_view(data,role,r["trial_id"])
            self.assertEqual(result["role"],role)
            self.assertNotIn("answer",result)
            self.assertNotIn("nonce",result)
            self.assertNotIn("fix_sha",result)
        self.assertNotIn("oracle_commitment",m.validate_view(m.view(r,"oracle"),"oracle",r["trial_id"]))
    def test_oracle_commitment_changes_with_nonce_and_truth(self):
        r=frozen()
        self.assertTrue(m.commitment_matches(r,r["nonce"],r["oracle"]))
        self.assertFalse(m.commitment_matches(r,b"x"*32,r["oracle"]))
        bad=dict(r["oracle"]);bad["answer"]={"expected":"ACCEPT","rule":"changed"}
        self.assertFalse(m.commitment_matches(r,r["nonce"],bad))
    def test_reject_cross_role_packet(self):
        r=frozen()
        with self.assertRaisesRegex(m.Refused,"FIELDS_DENIED"):
            m.validate_view(m.view(r,"treatment"),"oracle",r["trial_id"])
    def test_reject_duplicate_and_unexpected_fields(self):
        packet=m.view(frozen(),"selector")
        injected=packet[:-1]+b',"trial_id":"changed"}'
        with self.assertRaisesRegex(m.Refused,"DUPLICATE_FIELD_DENIED"):
            m.validate_view(injected,"selector","sealed-001")
        injected=packet[:-1]+b',"fix_sha":"secret"}'
        with self.assertRaisesRegex(m.Refused,"FIELDS_DENIED"):
            m.validate_view(injected,"selector","sealed-001")
    def test_reject_hidden_oracle_leak_to_treatment(self):
        r=frozen()
        packet=m.view(r,"treatment")
        injected=packet[:-1]+b',"answer":{"expected":"DENY"}}'
        with self.assertRaisesRegex(m.Refused,"FIELDS_DENIED"):
            m.validate_view(injected,"treatment",r["trial_id"])
    def test_reject_wrong_trial_or_requirement_bytes(self):
        r=frozen()
        with self.assertRaisesRegex(m.Refused,"ROLE_OR_TRIAL_MISMATCH"):
            m.validate_view(m.view(r,"oracle"),"oracle","different-001")
        obj=json.loads(m.view(r,"oracle"));obj["requirement"]="modified requirements"
        with self.assertRaisesRegex(m.Refused,"REQUIREMENT_BYTES_DRIFT"):
            m.validate_view(m.canonical(obj),"oracle",r["trial_id"])
    def test_nonfinite_and_nonobject_input_denied(self):
        with self.assertRaises(m.Refused):
            m.strict_read(b'{"x":NaN,"y":1}',{"x","y"})
        with self.assertRaises(m.Refused):
            m.strict_read(b'["not","object"]',{"x","y"})
    def test_role_conflation_is_denied(self):
        with self.assertRaisesRegex(m.Refused,"ROLE_CONFLATION_DENIED"):
            assess(oracle_id="selector-01")
    def test_missing_or_overbudget_cost_is_denied(self):
        with self.assertRaisesRegex(m.Refused,"TASK_BUDGET_EXCEEDED_OR_UNKNOWN"):
            assess(claimed_elapsed_ms=0)
        with self.assertRaisesRegex(m.Refused,"TASK_BUDGET_EXCEEDED_OR_UNKNOWN"):
            assess(claimed_elapsed_ms=30001)
    def test_missing_or_invalid_review_cost_does_not_infer_zero(self):
        self.assertFalse(assess()["review_cost_known"])
        self.assertTrue(assess(claimed_review_ms=0)["review_cost_known"])
        with self.assertRaisesRegex(m.Refused,"REVIEW_COST_DENIED"):
            assess(claimed_review_ms=-1)
    def test_forged_provider_attestation_never_qualifies_independence(self):
        v=assess(provider_evidence={"source":"claimed-separate-provider","verified":True})
        self.assertEqual(v["classification"],"NOT_EXECUTED_RESOURCE_GATE")
        self.assertFalse(v["provider_attestation_verified"])
        self.assertFalse(v["independence_verified"])
    def test_positive_custody_is_protocol_only(self):
        v=assess()
        self.assertEqual(v["packet_checks"],"EXECUTED_PACKET_PROTOCOL_ONLY")
        self.assertEqual(v["classification"],"NOT_EXECUTED_RESOURCE_GATE")
    def test_invalid_frozen_fields_fail_closed(self):
        with self.assertRaisesRegex(m.Refused,"NONCE_DENIED"):
            m.freeze(trial_id="sealed-001",source_commit="a"*40,
                requirement="A meaningful requirement",answer={"expected":"DENY","rule":"error"},
                nonce=b"x",budget_ms=1000)
        with self.assertRaisesRegex(m.Refused,"TIME_BUDGET_DENIED"):
            m.freeze(trial_id="sealed-001",source_commit="a"*40,
                requirement="A meaningful requirement",answer={"expected":"DENY","rule":"error"},
                nonce=b"n"*32,budget_ms=0)

    def test_tampered_frozen_answer_is_rejected_at_assessment(self):
        r=frozen()
        r["oracle"] = {**r["oracle"],"answer":{"expected":"ACCEPT","rule":"incorrectly replaced"}}
        with self.assertRaisesRegex(m.Refused,"ORACLE_COMMITMENT_DRIFT"):
            assess(r)

    def test_tampered_nonce_is_rejected_at_assessment(self):
        r=frozen()
        r["nonce"]=b"z"*32
        with self.assertRaisesRegex(m.Refused,"ORACLE_COMMITMENT_DRIFT"):
            assess(r)

    def test_requirement_replacement_after_oracle_freeze_rejected(self):
        r=frozen()
        r["requirement"]="A completely different requirement after commitment."
        with self.assertRaisesRegex(m.Refused,"ORACLE_REQUIREMENT_IDENTITY_DRIFT"):
            assess(r)

    def test_malformed_role_requirement_type_fails_closed(self):
        r=frozen()
        packet=json.loads(m.view(r,"oracle"))
        packet["requirement"]=None
        with self.assertRaisesRegex(m.Refused,"REQUIREMENT_TYPE_OR_BOUNDS_DENIED"):
            m.validate_view(m.canonical(packet),"oracle",r["trial_id"])

    def test_substituted_source_commit_rejected_against_frozen_role(self):
        r=frozen()
        obj=json.loads(m.view(r,"treatment"))
        obj["source_commit"]="b"*40
        m.validate_view(m.canonical(obj),"treatment",r["trial_id"])
        with self.assertRaisesRegex(m.Refused,"FROZEN_ROLE_PACKET_DRIFT"):
            m.validate_bound_view(r,m.canonical(obj),"treatment")

    def test_substituted_budget_rejected_against_frozen_role(self):
        r=frozen()
        obj=json.loads(m.view(r,"oracle"))
        obj["budget_ms"]=15000
        m.validate_view(m.canonical(obj),"oracle",r["trial_id"])
        with self.assertRaisesRegex(m.Refused,"FROZEN_ROLE_PACKET_DRIFT"):
            m.validate_bound_view(r,m.canonical(obj),"oracle")

    def test_substituted_oracle_commitment_rejected_against_frozen_role(self):
        r=frozen()
        obj=json.loads(m.view(r,"treatment"))
        obj["oracle_commitment"]="f"*64
        m.validate_view(m.canonical(obj),"treatment",r["trial_id"])
        with self.assertRaisesRegex(m.Refused,"FROZEN_ROLE_PACKET_DRIFT"):
            m.validate_bound_view(r,m.canonical(obj),"treatment")


if __name__=="__main__":
    unittest.main()
