#!/usr/bin/env python3
"""R7e synthetic role-projection and commitment gate, NOT an independent actor."""
from __future__ import annotations

import hashlib
import json
import re
from time import perf_counter

SCHEMA="method-custody-packet/v1"
TRIAL=re.compile(r"[a-z0-9][a-z0-9-]{2,63}\Z")
COMMIT=re.compile(r"[0-9a-f]{40}\Z")
DIGEST=re.compile(r"[0-9a-f]{64}\Z")
ROLES=("selector","oracle","treatment","assessor")
DOMAIN=b"r7e-oracle-commitment/v1\0"

class Refused(ValueError):
    pass

def require(test,code):
    if not test:raise Refused(code)

def canonical(value):
    return json.dumps(value,ensure_ascii=True,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8")

def strict_read(data,fields):
    require(type(data) is bytes and 10<=len(data)<=8192,"PACKET_SIZE_OR_TYPE_DENIED")
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"DUPLICATE_FIELD_DENIED")
            out[k]=v
        return out
    try:out=json.loads(data,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(Refused("NONFINITE_DENIED")))
    except (UnicodeDecodeError,json.JSONDecodeError,RecursionError) as exc:raise Refused("PACKET_JSON_INVALID") from exc
    require(type(out) is dict and set(out)==set(fields),"FIELDS_DENIED")
    return out

def freeze(*,trial_id,source_commit,requirement,answer,nonce,budget_ms):
    require(type(trial_id) is str and TRIAL.fullmatch(trial_id),"TRIAL_ID_DENIED")
    require(type(source_commit) is str and COMMIT.fullmatch(source_commit),"SOURCE_COMMIT_DENIED")
    require(type(requirement) is str and 8<=len(requirement)<=2048,"REQUIREMENT_DENIED")
    require(type(answer) is dict and set(answer)=={"expected","rule"},"ORACLE_SCHEMA_DENIED")
    require(answer["expected"] in ("ACCEPT","DENY") and type(answer["rule"]) is str and len(answer["rule"])>=3,
            "ORACLE_VALUES_DENIED")
    require(type(nonce) is bytes and len(nonce)==32,"NONCE_DENIED")
    require(type(budget_ms) is int and 10<=budget_ms<=300000,"TIME_BUDGET_DENIED")
    oracle={"trial_id":trial_id,"requirement_sha256":hashlib.sha256(requirement.encode()).hexdigest(),
            "answer":answer}
    commitment=hashlib.sha256(DOMAIN+trial_id.encode()+b"\0"+nonce+canonical(oracle)).hexdigest()
    return {"schema":SCHEMA,"trial_id":trial_id,"source_commit":source_commit,
            "requirement":requirement,"requirement_sha256":oracle["requirement_sha256"],
            "budget_ms":budget_ms,"oracle":oracle,"nonce":nonce,"commitment":commitment}

def view(record,role):
    require(role in ROLES,"ROLE_DENIED")
    common={"schema":SCHEMA,"role":role,"trial_id":record["trial_id"],
            "source_commit":record["source_commit"],"requirement_sha256":record["requirement_sha256"],
            "budget_ms":record["budget_ms"]}
    if role=="selector":
        common["assignment"]="Select one previously unseen public-safe defect; no source fix or score."
    elif role=="oracle":
        common["requirement"]=record["requirement"]
        common["assignment"]="Specify expected behavior from pre-fix requirements only."
    elif role=="treatment":
        common["requirement"]=record["requirement"]
        common["oracle_commitment"]=record["commitment"]
        common["assignment"]="Produce a candidate before seeing oracle output."
    elif role=="assessor":
        common["oracle_commitment"]=record["commitment"]
        common["assignment"]="Verify frozen result, exact source and independent provider evidence."
    allowed={
        "selector":set(common),"oracle":set(common),"treatment":set(common),"assessor":set(common),
    }
    encoded=canonical(common)
    require(set(strict_read(encoded,allowed[role]))==allowed[role],"ROLE_PROJECTION_INVALID")
    return encoded

def validate_view(data,role,trial_id):
    require(role in ROLES,"ROLE_DENIED")
    basic={"schema","role","trial_id","source_commit","requirement_sha256","budget_ms","assignment"}
    allowed=basic|({"requirement"} if role=="oracle" else
                   {"requirement","oracle_commitment"} if role=="treatment" else
                   {"oracle_commitment"} if role=="assessor" else set())
    obj=strict_read(data,allowed)
    require(obj["schema"]==SCHEMA and obj["role"]==role and obj["trial_id"]==trial_id,
            "ROLE_OR_TRIAL_MISMATCH")
    require(type(obj["source_commit"]) is str and COMMIT.fullmatch(obj["source_commit"]),
            "SOURCE_ID_INVALID")
    require(type(obj["requirement_sha256"]) is str and DIGEST.fullmatch(obj["requirement_sha256"]),
            "REQUIREMENT_ID_INVALID")
    require(type(obj["budget_ms"]) is int and 10<=obj["budget_ms"]<=300000,"BUDGET_INVALID")
    if "requirement" in obj:
        require(type(obj["requirement"]) is str and 8<=len(obj["requirement"])<=2048,
                "REQUIREMENT_TYPE_OR_BOUNDS_DENIED")
        require(hashlib.sha256(obj["requirement"].encode()).hexdigest()==obj["requirement_sha256"],
                "REQUIREMENT_BYTES_DRIFT")
    if "oracle_commitment" in obj:
        require(type(obj["oracle_commitment"]) is str and DIGEST.fullmatch(obj["oracle_commitment"]),
                "COMMITMENT_FORMAT_INVALID")
    return obj

def validate_bound_view(record,data,role):
    """Require the received role packet to be exactly the frozen projection.

    Structural validation alone cannot establish source, budget or
    commitment binding because those fields can be syntactically valid
    while referring to a different mission or oracle.
    """
    parsed=validate_view(data,role,record["trial_id"])
    expected=view(record,role)
    require(canonical(parsed)==expected,"FROZEN_ROLE_PACKET_DRIFT")
    return parsed

def commitment_matches(record,nonce,oracle):
    require(type(nonce) is bytes and len(nonce)==32,"NONCE_DENIED")
    require(type(oracle) is dict,"ORACLE_TYPE_DENIED")
    digest=hashlib.sha256(DOMAIN+record["trial_id"].encode()+b"\0"+nonce+canonical(oracle)).hexdigest()
    return digest==record["commitment"]

def assess_protocol(record,*,selector_id,oracle_id,treatment_id,assessor_id,
                    proposed_result,claimed_elapsed_ms,claimed_review_ms,provider_evidence):
    started=perf_counter()
    identities=(selector_id,oracle_id,treatment_id,assessor_id)
    require(all(type(x) is str and TRIAL.fullmatch(x) for x in identities),"ACTOR_ID_DENIED")
    require(len(set(identities))==4,"ROLE_CONFLATION_DENIED")
    require(type(proposed_result) is dict and set(proposed_result)=={"trial_id","observed"},
            "RESULT_FIELDS_DENIED")
    require(proposed_result["trial_id"]==record["trial_id"]
            and proposed_result["observed"] in ("ACCEPT","DENY","ERROR"),"RESULT_VALUES_DENIED")
    require(type(claimed_elapsed_ms) is int and 0<claimed_elapsed_ms<=record["budget_ms"],
            "TASK_BUDGET_EXCEEDED_OR_UNKNOWN")
    require(claimed_review_ms is None or
            (type(claimed_review_ms) is int and claimed_review_ms>=0),"REVIEW_COST_DENIED")
    require(commitment_matches(record,record["nonce"],record["oracle"]),
            "ORACLE_COMMITMENT_DRIFT")
    require(record["oracle"].get("trial_id")==record["trial_id"] and
            record["oracle"].get("requirement_sha256")==record["requirement_sha256"] and
            hashlib.sha256(record["requirement"].encode()).hexdigest()==record["requirement_sha256"],
            "ORACLE_REQUIREMENT_IDENTITY_DRIFT")
    require(type(provider_evidence) is dict and set(provider_evidence)=={"source","verified"},
            "PROVIDER_EVIDENCE_FIELDS_DENIED")
    # We cannot independently validate external actor identity or provider
    # receipts from self-submitted synthetic inputs. Even "verified": True
    # in an input is explicitly not native attestation.
    return {"schema":"method-custody-admission/v1",
            "classification":"NOT_EXECUTED_RESOURCE_GATE",
            "packet_checks":"EXECUTED_PACKET_PROTOCOL_ONLY",
            "independence_verified":False,
            "provider_attestation_verified":False,
            "review_cost_known":claimed_review_ms is not None,
            "reason":"NO_NATIVE_INDEPENDENT_ACTOR_WITNESS",
            "control_elapsed_ms":round((perf_counter()-started)*1000,4)}
