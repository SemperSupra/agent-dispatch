#!/usr/bin/env python3
"""Offline trace evidence reducer; trusted sensor admission is an external precondition.
No physical I/O, native driver, wire protocol changes, or inferred response origin.
"""
from dataclasses import dataclass, replace
from itertools import permutations, product
from pathlib import Path
import hashlib
import json

SOURCES = {"request":"host", "submit":"bus", "response":"device",
           "consume":"host", "timeout":"clock", "reset":"supervisor"}
MAX_EVENTS = 4096
MAX_COUNTER = (1 << 64) - 1
@dataclass(frozen=True)
class Event:
    ordinal: int
    source: str
    kind: str
    epoch: int
    generation: int = 0
    sequence: int = 0
    digest: str = ""
    validated: bool = False

def counter(x):
    return type(x) is int and 0 <= x <= MAX_COUNTER

def digest_ok(s):
    return isinstance(s,str) and len(s)==64 and all(c in "0123456789abcdef" for c in s)

def reduce_trace(events):
    # Ordered input is supplied by the collector, not sorted to hide missing evidence.
    epoch=0
    last_generation=0
    phase="EMPTY"
    active=None
    response_digest=None
    seen={}
    for index,e in enumerate(events):
        if index>=MAX_EVENTS:
            return "UNPROVEN_LIMIT"
        if not isinstance(e,Event) or not counter(e.ordinal) or not e.ordinal:
            return "INVALID"
        if not isinstance(e.kind,str) or not isinstance(e.source,str):
            return "INVALID"
        if SOURCES.get(e.kind)!=e.source:
            return "UNPROVEN_SOURCE"
        if (not counter(e.epoch) or not counter(e.generation)
                or not counter(e.sequence) or e.sequence>65535
                or type(e.validated) is not bool):
            return "INVALID"
        if e.ordinal in seen:
            if seen[e.ordinal]!=e:
                return "INVALID_CONFLICT"
            continue
        if e.ordinal!=len(seen)+1:
            return "UNPROVEN_GAP"
        seen[e.ordinal]=e
        if e.kind=="reset":
            if e.epoch!=epoch+1 or e.generation or e.sequence or e.digest!="" or e.validated:
                return "INVALID_RESET"
            epoch=e.epoch
            phase="ABORTED"
            active=None
            response_digest=None
            continue
        if e.epoch!=epoch or not e.generation:
            return "UNPROVEN_GENERATION"
        if e.kind=="request":
            if phase not in ("EMPTY","COMPLETE","ABORTED") or e.generation<=last_generation:
                return "INVALID_TRANSITION"
            if not digest_ok(e.digest) or e.validated:
                return "INVALID"
            last_generation=e.generation
            active=(e.generation,e.sequence,e.digest)
            response_digest=None
            phase="REQUEST"
            continue
        if active is None or (e.generation,e.sequence)!=active[:2]:
            return "UNPROVEN_GENERATION"
        if e.kind=="timeout":
            if phase not in ("REQUEST","SUBMITTED","OBSERVED") or e.digest!="" or e.validated:
                return "INVALID_TRANSITION"
            phase="ABORTED"
            active=None
            response_digest=None
        elif e.kind=="submit":
            if phase!="REQUEST" or e.digest!=active[2] or e.validated:
                return "INVALID_TRANSITION"
            phase="SUBMITTED"
        elif e.kind=="response":
            if phase!="SUBMITTED" or not digest_ok(e.digest) or not e.validated:
                return "UNPROVEN_RESPONSE"
            # generation is an independently admitted sensor observation.
            # It is never assigned by matching the expected wire sequence.
            response_digest=e.digest
            phase="OBSERVED"
        elif e.kind=="consume":
            if phase!="OBSERVED" or not e.validated or e.digest!=response_digest:
                return "UNPROVEN_CONSUMER"
            phase="COMPLETE"
        else:
            return "INVALID"
    return phase if phase in ("COMPLETE","ABORTED") else "INCOMPLETE"

REQ="a"*64
RESP="b"*64
def txn(g=1,seq=0,epoch=0,start=1):
    return [Event(start,"host","request",epoch,g,seq,REQ),
            Event(start+1,"bus","submit",epoch,g,seq,REQ),
            Event(start+2,"device","response",epoch,g,seq,RESP,True),
            Event(start+3,"host","consume",epoch,g,seq,RESP,True)]

def check(ok, label):
    if not ok: raise AssertionError(label)

def renumber(events):
    return [replace(e,ordinal=i+1) for i,e in enumerate(events)]

def main():
    cases={}
    valid=txn()
    check(reduce_trace(valid)=="COMPLETE","baseline")
    cases["baseline"]=1
    # Complete factorial over independent observability and identity factors.
    passes=0
    for goodgen,goodsource,submit,validated,consume,goodseq,gooddigest in product((False,True),repeat=7):
        events=list(valid)
        events[2]=replace(events[2],generation=1 if goodgen else 0,
            source="device" if goodsource else "host",validated=validated,
            sequence=0 if goodseq else 1)
        if not gooddigest:
            events[3]=replace(events[3],digest="c"*64)
        if not consume: events.pop()
        if not submit: events.pop(1)
        actual=reduce_trace(renumber(events))=="COMPLETE"
        expected=all((goodgen,goodsource,submit,validated,consume,goodseq,gooddigest))
        check(actual==expected,"factorial");passes+=actual
    cases["factorial"]={"total":128,"complete":passes,"not_complete":128-passes}
    passes=0
    for ordering in permutations(valid):
        actual=reduce_trace(renumber(ordering))=="COMPLETE"
        check(actual==(list(ordering)==valid),"ordering")
        passes+=actual
    cases["orderings"]={"total":24,"complete":passes}
    # All sequence values, reused under a distinct independently observed generation.
    for seq in range(65536):
        a,b=txn(1,seq),txn(2,seq,start=5)
        check(reduce_trace(a+b)=="COMPLETE","reuse")
        wrong=list(b);wrong[2]=replace(wrong[2],generation=1)
        check(reduce_trace(a+wrong)=="UNPROVEN_GENERATION","stale generation")
    cases["sequence_reuse"]={"positive":65536,"stale_refused":65536}
    # Duplicate transport deliveries do not create a second logical transition.
    for i in range(4):
        for j in range(i+1,5):
            repeated=valid[:j]+[valid[i]]+valid[j:]
            check(reduce_trace(repeated)=="COMPLETE","idempotent duplicate")
    cases["duplicate_deliveries"]=10
    check(reduce_trace(valid+[replace(valid[0],digest="c"*64)])=="INVALID_CONFLICT","conflict")
    check(reduce_trace(valid[:1]+valid[2:])=="UNPROVEN_GAP","gap")
    check(reduce_trace([valid[1],valid[0]]+valid[2:])=="UNPROVEN_GAP","out of order ordinal")
    check(reduce_trace(valid[:3])=="INCOMPLETE","no consumer")
    check(reduce_trace(valid+[replace(valid[-1],ordinal=5)])!="COMPLETE","new duplicate consume")
    check(reduce_trace(valid+txn(1,start=5))=="INVALID_TRANSITION","generation reuse")
    check(reduce_trace(valid+[replace(valid[-1],ordinal=5,source="device")])=="UNPROVEN_SOURCE","source")
    cases["trace_controls"]=7
    # Timeout/reset cut off pending evidence. A subsequent transaction requires a new generation.
    for i in (1,2,3):
        prefix=valid[:i]
        timeout=Event(i+1,"clock","timeout",0,1,0)
        reset=Event(i+1,"supervisor","reset",1)
        check(reduce_trace(prefix+[timeout])=="ABORTED","timeout")
        check(reduce_trace(prefix+[reset])=="ABORTED","reset")
        check(reduce_trace(prefix+[timeout]+txn(2,start=i+2))=="COMPLETE","recovery timeout")
        check(reduce_trace(prefix+[reset]+txn(2,epoch=1,start=i+2))=="COMPLETE","recovery reset")
        check(reduce_trace(prefix+[reset]+[replace(valid[2],ordinal=i+2)])=="UNPROVEN_GENERATION","late pre-reset")
        check(reduce_trace(prefix+[timeout]+[replace(valid[2],ordinal=i+2)])=="UNPROVEN_GENERATION","late timeout")
    cases["reset_timeout"]=18
    check(reduce_trace([valid[0]]*(MAX_EVENTS+1))=="UNPROVEN_LIMIT","bound")
    cases["resource_bound"]=1
    # Same input, same result; no mutable global state or external side effects.
    check(reduce_trace(valid)==reduce_trace(valid)=="COMPLETE","repeat")
    cases["determinism"]=1
    report={"schema":"offline.transaction-evidence/1","verdict":"PASS_SYNTHETIC_TRACE_REDUCTION",
            "source_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "cases":cases,"trusted_sensor_admission_implemented":False,
            "actual_driver_executed":False,"actual_device_provenance":False,
            "wire_response_generated":False,"physical_access":False,"full_cre":False}
    out=Path("out-transaction");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":
    main()
