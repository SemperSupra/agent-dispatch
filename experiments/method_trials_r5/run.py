#!/usr/bin/env python3
"""Historical before/after verifier experiment; public synthetic evidence only."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import argparse, hashlib, json, os, platform, re, subprocess, sys, tempfile, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
PRE="2f2255ed98bbab5822d4b5b58eee862bbecd59f2"
FIX="b50e3247bc2c6030b26d91c262b5962c51d37242"
SUBJECT="scripts/verify_gha_assignment_receipt.py"
TEST="tests/test_gha_assignment_execution.py"
FILES=[SUBJECT,"scripts/gha_assignment_contract.py","scripts/gha_assignment_execute.py",
       "scripts/gha_workload_request.py","scripts/verify_gha_typed_receipt.py",TEST,
       "requests/gha/cpu-x64-arithmetic-v1.json","requests/gha/cpu-arm64-contract-v1.json"]
PINS={
    (PRE,SUBJECT):"3e074559ce5ba0892a72a4f66f20a91e677dd2ba",
    (FIX,SUBJECT):"1eb60fdfddf03c454cfb1d5f08a951623ad31058",
    (PRE,TEST):"17b33574d4996318daab05c8a91866ec2cc6401a",
    (FIX,TEST):"709efb2dabc951ff2bafd064fa63ea2860f4caca",
    (PRE,"scripts/gha_assignment_contract.py"):"f55ff4d4d2337c660cfd94c31e84720b1c1f5fa9",
    (PRE,"scripts/gha_assignment_execute.py"):"3900822af4931e845e10b68368377597e9ee9cfa",
    (PRE,"scripts/gha_workload_request.py"):"b6d5130133aac58077cd736ff96c398628a852e9"
}
def shell(argv,cwd=ROOT,timeout=45):
    return subprocess.run(argv,cwd=cwd,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
def git_value(*args):
    out=shell(["git",*args])
    if out.returncode:raise RuntimeError("GIT_FAILURE:"+out.stderr.decode()[-150:])
    return out.stdout.decode().strip()
def obtain_history():
    p=shell(["git","-c","protocol.version=2","fetch","--no-tags","--depth=2","origin",FIX],timeout=55)
    if p.returncode:raise RuntimeError("PUBLIC_HISTORICAL_FETCH_FAILED:"+p.stderr.decode()[-150:])
    if git_value("rev-list","--parents","-n","1",FIX).split()!=[FIX,PRE]:
        raise RuntimeError("PARENT_IDENTITY_DRIFT")
    for (ref,path),sha in PINS.items():
        if git_value("rev-parse",ref+":"+path)!=sha:
            raise RuntimeError("HISTORICAL_BLOB_DRIFT:"+path)
def materialize(directory,ref,tests_ref):
    for path in FILES:
        tag=tests_ref if path==TEST else ref
        p=shell(["git","show",tag+":"+path])
        if p.returncode:raise RuntimeError("MISSING_HISTORICAL_BLOB:"+path)
        out=directory/path
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_bytes(p.stdout)
def suite(directory):
    start=time.monotonic()
    p=shell([sys.executable,"-m","unittest","discover","-s","tests",
        "-p","test_gha_assignment_execution.py","-v"],cwd=directory,timeout=55)
    err=p.stderr.decode("utf-8","replace")
    found=re.search(r"Ran (\d+) tests?",err)
    count=int(found.group(1)) if found else 0
    return {"tests_run":count,"passed":p.returncode==0 and count>=5,
            "returncode":p.returncode,"elapsed_seconds":round(time.monotonic()-start,4),
            "failures":sorted(set(re.findall(r"^(?:ERROR|FAIL): ([^ ]+)",err,re.M))),
            "diagnostic":err[-700:] if p.returncode else None}
def worker(path):
    sys.path.insert(0,str(path/"scripts"))
    sys.path.insert(0,str(path/"tests"))
    import verify_gha_assignment_receipt as target
    import gha_assignment_contract as assignment
    import test_gha_assignment_execution as historical_tests
    raw,plan,_receipt,encoded=historical_tests.built()
    doc=json.loads(raw)
    fmt="%Y-%m-%dT%H:%M:%SZ"
    issued=datetime.strptime(doc["issued_at"],fmt).replace(tzinfo=timezone.utc)
    expires=datetime.strptime(doc["expires_at"],fmt).replace(tzinfo=timezone.utc)
    stamp=lambda dt: dt.strftime(fmt)
    created=stamp(issued+timedelta(seconds=20))
    late=expires+timedelta(days=7)
    cases=[
      ("live-current","ACCEPT",{"now":issued+timedelta(seconds=20)}),
      ("delayed-current","DENY",{"now":late}),
      ("historical-native","ACCEPT",{"trusted_native_created_at":created}),
      ("native-before-issued","DENY",{"trusted_native_created_at":stamp(issued-timedelta(minutes=3))}),
      ("native-at-expiry","DENY",{"trusted_native_created_at":stamp(expires)}),
      ("native-malformed","DENY",{"trusted_native_created_at":"not-an-instant"}),
      ("ambiguous-both-clocks","DENY",{"trusted_native_created_at":created,"now":late})
    ]
    rows=[]
    for name,expected,kw in cases:
        begin=time.monotonic()
        try:
            verdict=target.evaluate(assignment_json=raw,receipt_bytes=encoded,
                trusted_source_sha="a"*40,trusted_run_id="38544093548",
                trusted_runner=plan["runner"],
                trusted_receipt_sha256=hashlib.sha256(encoded).hexdigest(),**kw)
            observed,reason="ACCEPT",verdict.get("classification")
        except (target.base.VerdictError,assignment.Denied) as exc:
            observed,reason="DENY",str(exc)
        except Exception as exc:
            observed,reason="ERROR",type(exc).__name__
        rows.append({"id":name,"expected":expected,"observed":observed,
                     "pass":observed==expected,"reason":reason,
                     "seconds":round(time.monotonic()-begin,6)})
    print(json.dumps(rows,sort_keys=True,separators=(",",":")))
def probe(path):
    start=time.monotonic()
    p=shell([sys.executable,str(Path(__file__).resolve()),"--worker",str(path)],timeout=30)
    if p.returncode:return {"status":"WORKER_ERROR","diagnostic":p.stderr.decode()[-600:]}
    try: rows=json.loads(p.stdout)
    except ValueError:return {"status":"INVALID_JSON"}
    if not isinstance(rows,list) or len(rows)!=7 or len({x["id"] for x in rows})!=7:
        return {"status":"INVALID_LEDGER"}
    return {"status":"EXECUTED","cases":rows,
            "pass_count":sum(x["pass"] for x in rows),
            "elapsed_seconds":round(time.monotonic()-start,4)}
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",default=".method-trials/r5-receipt.json")
    parser.add_argument("--worker")
    a=parser.parse_args()
    if a.worker:worker(Path(a.worker));return 0
    obtain_history()
    started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="historical-r5-") as temp:
        base=Path(temp)
        configs={"pre_old":(PRE,PRE),"pre_new":(PRE,FIX),"fix_new":(FIX,FIX)}
        result={}
        for name,(src,tst) in configs.items():
            dest=base/name
            materialize(dest,src,tst)
            result[name]={"suite":suite(dest)}
        for name in ("pre_old","fix_new"):result[name]["probe"]=probe(base/name)
    original={x["id"]:x for x in result["pre_old"]["probe"].get("cases",[])}
    repaired={x["id"]:x for x in result["fix_new"]["probe"].get("cases",[])}
    baselines=(result["pre_old"]["suite"]["passed"]
        and result["fix_new"]["suite"]["passed"]
        and result["pre_old"]["suite"]["tests_run"]==5
        and result["pre_new"]["suite"]["tests_run"]==8
        and not result["pre_new"]["suite"]["passed"]
        and result["fix_new"]["suite"]["tests_run"]==8)
    oracle=(len(original)==len(repaired)==7
        and all(x["pass"] for x in repaired.values())
        and original["live-current"]["pass"]
        and original["delayed-current"]["pass"]
        and original["historical-native"]["observed"]=="ERROR")
    valid=baselines and oracle
    record={
      "schema":"historical-receipt-method-trial/v1",
      "classification":"EXECUTED_PASSED" if valid else "EXECUTED_FAILED",
      "scope":"PUBLIC_SYNTHETIC_OFFLINE_ONLY",
      "source_commits":{"pre":PRE,"fixed":FIX},
      "historical_blob_ids":{k[0]+":"+k[1]:v for k,v in PINS.items()},
      "checkout":git_value("rev-parse","HEAD"),
      "environment":{"python":sys.version,"platform":platform.platform(),
         "image":os.getenv("ImageOS"),"native_run_id":os.getenv("GITHUB_RUN_ID")},
      "controls":{"baseline_valid":baselines,"temporal_oracle_valid":oracle},
      "arms":result,
      "total_elapsed_seconds":round(time.monotonic()-started,4),
      "limitations":["One real historical correction; not a defect population.",
         "Post-fix tests were co-authored with fix, not independent.",
         "Harness-authored synthetic provider time, not an actual native provider event.",
         "Pre-fix evaluator cannot accept new native timestamp API; TypeError is not typed denial.",
         "No private DLE authentication, real dispatch or provider-operation claim."]
    }
    raw=json.dumps(record,sort_keys=True,indent=2)+"\n"
    dest=Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(raw)
    print("R5_RECEIPT "+json.dumps(record,sort_keys=True,separators=(",",":")))
    print("R5_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
    return 0 if valid else 1
if __name__=="__main__":raise SystemExit(main())
