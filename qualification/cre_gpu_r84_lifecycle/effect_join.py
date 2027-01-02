#!/usr/bin/env python3
"""Synthetic evidence join using the existing R83 FECS trace guard.
A later context-switch trace is not proof of a stop/start operation itself.
"""
import copy
import hashlib
import importlib.util
import itertools
import json
import pathlib
import sys
def need(ok,msg):
    if not ok: raise ValueError(msg)
path=pathlib.Path(sys.argv[1]).resolve()
raw=path.read_bytes()
need(hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()=="6ad11406f466301c27e372c6fa7dfedfb73b01f8","trace guard pin")
spec=importlib.util.spec_from_file_location("r83_trace",path)
trace=importlib.util.module_from_spec(spec);spec.loader.exec_module(trace)
receipt=json.loads(pathlib.Path(sys.argv[2]).read_text())
need(receipt["classification"]=="PASS" and receipt["failed_start_count_zero_retry_no_submission"] is True
     and receipt["dummy_one_accepted_by_host"] is True,"actual host fixture receipt")
# These observation flags represent independent observations for the fixture;
# they are not authenticated producer inputs and cannot grant real permissions.
FLAGS=("stop_observed","start_observed","elpg_restored","size_provenance",
       "size_within_admitted_extent","current_generation","no_loss","context_readback")
def qualify(a,o,flags):
    if set(flags)!=set(FLAGS) or any(flags[k] is not True for k in FLAGS):
        return "UNKNOWN"
    if trace.check(a,o)["classification"]!="CONSISTENT_SYNTHETIC_TRANSITION":
        return "UNKNOWN"
    return "CONSISTENT_SYNTHETIC_LIFECYCLE_AND_LATER_TRANSITION"
accept=0;refuse=0
for slot,ack,swap in itertools.product((0,1023),(2,10,11,12,13),(False,True)):
    a,o=trace.specimen(slot,ack,1000,swap)
    for combo in itertools.product((False,True),repeat=len(FLAGS)):
        outcome=qualify(a,o,dict(zip(FLAGS,combo)))
        expected=all(combo)
        need((outcome!="UNKNOWN")==expected,"effect join")
        accept+=expected;refuse+=not expected
a,o=trace.specimen(1023,2,1000,False)
good=dict.fromkeys(FLAGS,True)
controls={}
for key,value in (("epoch","foreign"),("old_generation",11),("loss_count",1),
                  ("independent_after",(99,0x300)),("producer_after",4096)):
    bad=copy.deepcopy(o);bad[key]=value
    need(qualify(a,bad,good)=="UNKNOWN","trace negative")
    controls[key]=True
bad=dict(good);bad["start_observed"]=1
need(qualify(a,o,bad)=="UNKNOWN","nonboolean evidence")
controls["nonboolean_evidence"]=True
need(accept==20 and refuse==5100,"matrix count")
result={"classification":"PASS","scope":"synthetic evidence consistency composition only",
        "accepted":accept,"refused":refuse,"extra_controls":controls,
        "existing_trace_guard_blob":"6ad11406f466301c27e372c6fa7dfedfb73b01f8",
        "stop_start_proof_from_trace":False,"causation_proven":False,"authenticated_provenance":False,
        "native_execution":False,"admission":False}
pathlib.Path(sys.argv[3]).write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print("R84_JOIN",json.dumps(result,sort_keys=True))
