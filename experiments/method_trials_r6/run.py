#!/usr/bin/env python3
"""R6 public synthetic historical source-byte contract replay.

The externally specified oracle compares raw stage-0 Git blob bytes with the
index identity. The target's own source_check outcomes never define expected
results. No container, network, provider or installation action is invoked.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
PRE="0cceff6062825e7b3ca6781eaaf5dafc3294d690"
FIX="2dae1f3c8178b9a7725170b6b590af97d61d0e0e"
SOURCE="qualification/cre/renewable_recovery/operate.py"
PINS={PRE:"553a3b56f72e20077d4778bd634c664260b160a4",
      FIX:"ea8367c62de66877f0a2ecd93b593d09b4ee8dba"}
TRACKED="qualification/cre/renewable_recovery/probe.txt"
SCOPE=("qualification/cre/renewable_recovery/",
       "qualification/cre/protected_recovery/",
       "qualification/cre/primitive_smoke/sealed/",
       ".github/workflows/cre-renewable-recovery.yml")

def command(args,cwd=ROOT,timeout=40):
    return subprocess.run(args,cwd=cwd,stdin=subprocess.DEVNULL,
       stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=timeout)

def ok(args,cwd=ROOT):
    p=command(args,cwd)
    if p.returncode:
        raise RuntimeError("COMMAND_FAIL:"+str(args[:3])+":"+p.stderr.decode("utf-8","replace")[-200:])
    return p.stdout

def git(*args,cwd=ROOT):
    return ok(["git",*args],cwd=cwd).decode("utf-8","replace").strip()

def frozen_history():
    p=command(["git","-c","protocol.version=2","fetch","--no-tags","--depth=2","origin",FIX],timeout=55)
    if p.returncode:
        raise RuntimeError("PUBLIC_HISTORICAL_FETCH_FAILED:"+p.stderr.decode("utf-8","replace")[-200:])
    if git("rev-list","--parents","-n","1",FIX).split()!=[FIX,PRE]:
        raise RuntimeError("HISTORICAL_PARENT_DRIFT")
    for ref,expected in PINS.items():
        if git("rev-parse",ref+":"+SOURCE)!=expected:
            raise RuntimeError("HISTORICAL_BLOB_DRIFT:"+ref)

def read_historical(ref):
    return ok(["git","show",ref+":"+SOURCE])

def load_subject(ref,code,target):
    # Module is materialized in a disposable directory with no production
    # authority; source_check is the only subject function called.
    path=target/(ref+".py")
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(code)
    spec=importlib.util.spec_from_file_location("historical_r6_"+ref[:12],path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module

def setup(case,location):
    ok(["git","init","-q"],cwd=location)
    git("config","user.name","R6 synthetic observer",cwd=location)
    git("config","user.email","r6@example.invalid",cwd=location)
    target=location/TRACKED
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_bytes(b"abc\n")
    # Attributes are committed but live outside the protected source scope.
    if case=="filter-clean-raw-drift":
        git("config","filter.r6-smudge.smudge","sed s/abc/xyz/g",cwd=location)
        git("config","filter.r6-smudge.clean","sed s/xyz/abc/g",cwd=location)
        (location/".gitattributes").write_text(TRACKED+" filter=r6-smudge\n")
    git("add","--all",cwd=location)
    git("commit","-qm","synthetic fixture",cwd=location)
    if case=="filter-clean-raw-drift":
        target.unlink()
        git("checkout","HEAD","--",TRACKED,cwd=location)
    elif case=="tracked-dirty":
        target.write_bytes(b"changed by untrusted worker\n")
    elif case=="untracked-scope":
        (target.parent/"unreviewed.txt").write_text("injected outside Git index\n")
    elif case!="clean-exact":
        raise RuntimeError("INVALID_CASE")
    return git("rev-parse","HEAD",cwd=location)

def independent_oracle(location):
    """Standard-library Git blob hash + stage-0 index and physical file."""
    status=ok(["git","status","--porcelain","--untracked-files=all","--",*SCOPE],cwd=location).decode()
    data=ok(["git","ls-files","--stage","-z","--",*SCOPE],cwd=location)
    entries=[]
    for item in data.split(b"\0"):
        if not item:continue
        meta,path=item.split(b"\t",1)
        mode,sha,stage=meta.split()
        name=os.fsdecode(path)
        tracked=location/name
        physical=(tracked.read_bytes() if tracked.is_file() and not tracked.is_symlink() else None)
        raw_digest=(hashlib.sha1(b"blob "+str(len(physical)).encode()+b"\0"+physical).hexdigest()
                    if physical is not None else None)
        entries.append({"file":name,"mode":mode.decode(),"stage":stage.decode(),
                        "index_oid":sha.decode(),"raw_oid":raw_digest,
                        "same_bytes":raw_digest==sha.decode(),
                        "is_regular":physical is not None})
    accepts=not status and bool(entries) and all(
        r["stage"]=="0" and r["mode"] in ("100644","100755") and
        r["same_bytes"] and r["is_regular"] for r in entries)
    return {"decision":"ACCEPT" if accepts else "DENY",
            "status_clean":not bool(status),"index_count":len(entries),
            "entries":entries}

def subject_outcome(subject,location,checkout):
    subject.ROOT=location
    started=time.perf_counter()
    calls=0
    original_query=subject.query
    def counted(*args):
        nonlocal calls
        calls+=1
        return original_query(*args)
    subject.query=counted
    try:
        try:
            subject.source_check(checkout)
            result={"observed":"ACCEPT","reason":None}
        except subject.Refused as exc:
            result={"observed":"DENY","reason":str(exc)}
        except Exception as exc:
            result={"observed":"ERROR","reason":type(exc).__name__}
    finally:
        subject.query=original_query
    result.update({"queries":calls,"elapsed_seconds":round(time.perf_counter()-started,6)})
    return result

def run(out):
    frozen_history()
    started=time.perf_counter()
    cases=["clean-exact","tracked-dirty","filter-clean-raw-drift","untracked-scope"]
    summary=[]
    with tempfile.TemporaryDirectory(prefix="r6-historical-byte-contract-") as tmp:
        parent=Path(tmp)
        sources=parent/"historical"
        modules={key:load_subject(key,read_historical(key),sources) for key in (PRE,FIX)}
        for name in cases:
            folder=parent/name
            folder.mkdir()
            head=setup(name,folder)
            oracle=independent_oracle(folder)
            old=subject_outcome(modules[PRE],folder,head)
            new=subject_outcome(modules[FIX],folder,head)
            independent=oracle["decision"]
            summary.append({"case":name,"expected":independent,
                "reference":old,"corrected":new,
                "reference_conforms":old["observed"]==independent,
                "corrected_conforms":new["observed"]==independent,
                "oracle":oracle})
    rows={x["case"]:x for x in summary}
    held=(len(rows)==4
          and rows["clean-exact"]["expected"]=="ACCEPT"
          and rows["tracked-dirty"]["expected"]=="DENY"
          and rows["filter-clean-raw-drift"]["expected"]=="DENY"
          and rows["filter-clean-raw-drift"]["oracle"]["status_clean"]
          and rows["untracked-scope"]["expected"]=="DENY"
          and all(x["corrected_conforms"] for x in summary)
          and all(x["reference_conforms"] for x in summary if x["case"]!="filter-clean-raw-drift")
          and rows["filter-clean-raw-drift"]["reference"]["observed"]=="ACCEPT"
          and rows["filter-clean-raw-drift"]["corrected"]["observed"]=="DENY"
          and rows["filter-clean-raw-drift"]["corrected"]["reason"]=="source_byte_mismatch")
    receipt={"schema":"historical-byte-integrity-method-r6/v1",
       "classification":"EXECUTED_PASSED" if held else "EXECUTED_FAILED",
       "scope":"PUBLIC_SYNTHETIC_GIT_WORKTREE_ONLY",
       "source_history":{"parent":PRE,"fixed":FIX,"blob_sha":PINS},
       "candidate_checkout":git("rev-parse","HEAD"),
       "environment":{"python":sys.version,"platform":platform.platform(),
             "image":os.getenv("ImageOS"),"native_run_id":os.getenv("GITHUB_RUN_ID"),
             "git":git("--version")},
       "cases":summary,
       "summary":{"reference_pass":sum(x["reference_conforms"] for x in summary),
          "corrected_pass":sum(x["corrected_conforms"] for x in summary),
          "cases":len(summary),
          "normal_git_status_missed_filtered_drift":rows["filter-clean-raw-drift"]["reference"]["observed"]=="ACCEPT",
          "oracle_confirmed_status_clean":rows["filter-clean-raw-drift"]["oracle"]["status_clean"]},
       "total_elapsed_seconds":round(time.perf_counter()-started,5),
       "limitations":["One preselected historical source-integrity defect family.",
          "Oracle is SHA-1 Git blob raw-byte identity for this repository object format.",
          "Only source_check invoked; no Docker, full preflight or CRE native pipeline.",
          "Known fix selected in advance; not blind method efficacy or prevalence.",
          "Two runner replays are not independent defect samples.",
          "No operator, provider or downstream job admitted."]}
    dest=Path(out);dest.parent.mkdir(parents=True,exist_ok=True)
    raw=json.dumps(receipt,sort_keys=True,indent=2)+"\n"
    dest.write_text(raw)
    print("R6_RECEIPT "+json.dumps(receipt,sort_keys=True,separators=(",",":")))
    print("R6_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
    return 0 if held else 1

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",default=".method-trials/r6-receipt.json")
    return run(parser.parse_args().out)
if __name__=="__main__":
    raise SystemExit(main())
