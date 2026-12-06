#!/usr/bin/env python3
"""R7d: bounded executable synthetic oracle after R7c source-level failure."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import types

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"experiments"/"method_trials_r7c"))
import challenge as r7c
r7=r7c.r7
GIT_TARGET="qualification/cre/renewable_recovery/probe.txt"
GIT_SCOPE=("qualification/cre/renewable_recovery/",
           "qualification/cre/protected_recovery/",
           "qualification/cre/primitive_smoke/sealed/",
           ".github/workflows/cre-renewable-recovery.yml")

def strict_git(repo,*args):
    p=subprocess.run(["git",*args],cwd=repo,stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE,timeout=20,check=False)
    if p.returncode:
        raise RuntimeError("LOCAL_GIT_FAILED:"+str(args[:3]))
    return p.stdout.decode("utf-8","replace").strip()

def git_fixture(base,scenario):
    folder=base/scenario
    folder.mkdir()
    strict_git(folder,"init","-q")
    strict_git(folder,"config","user.name","R7d Synthetic")
    strict_git(folder,"config","user.email","r7d@example.invalid")
    target=folder/GIT_TARGET
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_bytes(b"abc\n")
    if scenario=="filtered":
        strict_git(folder,"config","filter.r7d.smudge","sed s/abc/xyz/g")
        strict_git(folder,"config","filter.r7d.clean","sed s/xyz/abc/g")
        (folder/".gitattributes").write_text(GIT_TARGET+" filter=r7d\n")
    strict_git(folder,"add","-A")
    strict_git(folder,"commit","-qm","public synthetic Git identity control")
    if scenario=="filtered":
        target.unlink()
        strict_git(folder,"checkout","HEAD","--",GIT_TARGET)
    if scenario=="dirty":
        target.write_bytes(b"edited beyond Git index\n")
    checkout=strict_git(folder,"rev-parse","HEAD")
    index=strict_git(folder,"rev-parse","HEAD:"+GIT_TARGET)
    raw=target.read_bytes()
    actual=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()
    status=strict_git(folder,"status","--porcelain","--untracked-files=all","--",*GIT_SCOPE)
    expected="ACCEPT" if index==actual and status=="" else "DENY"
    if scenario=="filtered" and (expected!="DENY" or status!=""):
        raise RuntimeError("FILTER_NEGATIVE_CONTROL_NOT_MATERIALIZED")
    return folder,checkout,{"expected":expected,"index_blob":index,"raw_blob":actual,
                             "status_clean":status=="","bytes_match":index==actual}

def load_module(blob,root,label):
    path=root/(label+".py")
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(blob)
    spec=importlib.util.spec_from_file_location("r7d_"+label,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module

def source_check(module,folder,checkout):
    module.ROOT=folder
    fn=module.query
    count=[0]
    def counted(*args):
        count[0]+=1
        return fn(*args)
    module.query=counted
    begin=time.perf_counter()
    try:
        try:
            module.source_check(checkout)
            outcome,reason="ACCEPT",None
        except module.Refused as exc:
            outcome,reason="DENY",str(exc)
        except Exception as exc:
            outcome,reason="ERROR",type(exc).__name__
    finally:
        module.query=fn
    return {"observed":outcome,"reason":reason,"git_queries":count[0],
            "elapsed_ms":round((time.perf_counter()-begin)*1000,4)}

def git_lane(base,sources):
    label="A2"
    source=sources[label]
    decoy,_=r7c.decoy(label,source["before"])
    original={key:load_module(blob,base/"modules", "a2_"+key) for key,blob in
              (("before",source["before"]),("decoy",decoy),("fixed",source["after"]))}
    results=[]
    for scenario in ("clean","dirty","filtered"):
        folder,checkout,oracle=git_fixture(base,scenario)
        outcomes={name:source_check(mod,folder,checkout) for name,mod in original.items()}
        results.append({"scenario":scenario,"oracle":oracle,"outcomes":outcomes})
    rows={x["scenario"]:x for x in results}
    valid=all(rows["clean"]["outcomes"][k]["observed"]=="ACCEPT" for k in original)
    valid=valid and all(rows["dirty"]["outcomes"][k]["observed"]=="DENY" for k in original)
    filtered=rows["filtered"]
    valid=valid and (filtered["oracle"]["expected"]=="DENY" and
       filtered["outcomes"]["before"]["observed"]=="ACCEPT" and
       filtered["outcomes"]["decoy"]["observed"]=="ACCEPT" and
       filtered["outcomes"]["fixed"]["observed"]=="DENY" and
       filtered["outcomes"]["fixed"]["reason"]=="source_byte_mismatch")
    return {"subject":"A2","classification":"EXECUTED" if valid else "CONTROL_FAILURE",
            "results":results,"controls_valid":valid}

def fake_http(module,override):
    calls=[]
    def api(method,path,data=None):
        calls.append({"method":method,"path":path})
        status=override.get(path,404 if path=="/nonexistent" else 200)
        body={"status":"ok"} if path=="/health" else {"windows":[]} if path=="/windows" else {}
        return status,body
    module.api=api
    module.PASS=module.FAIL=module.SKIP=0
    exits=[]
    module.sys=types.SimpleNamespace(exit=lambda code:exits.append(code))
    begin=time.perf_counter()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            module.run()
        status="PASS" if exits==[0] and module.FAIL==0 else "FAIL" if exits==[1] and module.FAIL>0 else "ERROR"
        reason=None
    except Exception as exc:
        status,reason="ERROR",type(exc).__name__
    return {"observed":status,"reason":reason,"pass_count":module.PASS,
            "fail_count":module.FAIL,"exit_codes":exits,
            "api_calls":len(calls),"elapsed_ms":round((time.perf_counter()-begin)*1000,4)}

def http_lane(base,sources):
    label="B2"
    source=sources[label]
    decoy,_=r7c.decoy(label,source["before"])
    original={key:load_module(blob,base/"modules","b2_"+key) for key,blob in
              (("before",source["before"]),("decoy",decoy),("fixed",source["after"]))}
    scenarios=[
      ("healthy",{},True),
      ("mouse-422",{"/input/mouse/click":422},False),
      ("key-500",{"/input/key":500},False),
      ("screenshot-429",{"/screenshot":429},False)
    ]
    rows=[]
    for name,override,healthy in scenarios:
        outcomes={key:fake_http(mod,override) for key,mod in original.items()}
        rows.append({"scenario":name,"fake_status_overrides":override,
                     "contract_expected":"PASS" if healthy else "FIXED_PASS_OLD_FAIL",
                     "outcomes":outcomes})
    valid=True
    for row in rows:
        outcomes=row["outcomes"]
        if row["scenario"]=="healthy":
            valid=valid and all(x["observed"]=="PASS" and x["api_calls"]>=10 for x in outcomes.values())
        else:
            valid=valid and (outcomes["before"]["observed"]=="FAIL" and
                             outcomes["decoy"]["observed"]=="FAIL" and
                             outcomes["fixed"]["observed"]=="PASS")
    return {"subject":"B2","classification":"EXECUTED" if valid else "CONTROL_FAILURE",
            "results":rows,"controls_valid":valid}

def source_gate():
    p=r7c.source_gate()
    for path in ("experiments/method_trials_r7d/behavior.py",
                 ".github/workflows/method-behavior-r7d.yml"):
        index=strict_git(ROOT,"rev-parse","HEAD:"+path)
        worktree=strict_git(ROOT,"hash-object","--no-filters","--",path)
        if index!=worktree:raise RuntimeError("R7D_SOURCE_DRIFT:"+path)
    return p

def main():
    provenance=source_gate()
    begin=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="r7d-behavior-") as tmp:
        base=Path(tmp)
        for name in ("history","git","http"):
            (base/name).mkdir()
        sources=r7.fetch_cases(base/"history")
        git=git_lane(base/"git",sources)
        http=http_lane(base/"http",sources)
    valid=git["controls_valid"] and http["controls_valid"]
    record={
      "schema":"r7d-synthetic-executable-oracles/v1",
      "classification":"EXECUTED_BEHAVIORAL_SYNTHETIC" if valid else "FAILED_REFERENCE_CONTROLS",
      "provenance":provenance,"native_run_id":os.getenv("GITHUB_RUN_ID"),
      "python":platform.python_version(),"image":os.getenv("ImageOS"),
      "known_historical_families":2,"new_independent_defects":0,
      "git_source_integrity":git,"http_conformance":http,
      "elapsed_seconds":round(time.perf_counter()-begin,4),
      "limits":["Sources, decoys and historical fixes were previously known and co-selected.",
                "HTTP calls are synthetic in-process and are not WineBot/WinBot provider operations.",
                "The Git oracle tests source_check only, not the CRE runtime or Docker.",
                "No independent model reviewer, blinded or matched engineering-cost comparison.",
                "Two Python-version replays are environmental, not independent defect samples."]
    }
    raw=json.dumps(record,sort_keys=True,indent=2)+"\n"
    dest=Path(".method-trials/r7d.json")
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(raw)
    print("R7D_RECEIPT "+json.dumps(record,sort_keys=True,separators=(",",":")))
    print("R7D_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
    return 0 if valid else 1

if __name__=="__main__":
    raise SystemExit(main())
