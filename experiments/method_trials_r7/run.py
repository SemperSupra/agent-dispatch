#!/usr/bin/env python3
"""R7 method-instrument feasibility: 2x2 source-level oracles.

DO NOT use to claim method efficacy, independent adjudication or provider
qualification. Cases were known to authors; current scripts never execute
historical product code or invoke private providers.
"""
from __future__ import annotations

import ast
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time

CASES = [
 {"id":"A1","repo":"SemperSupra/agent-dispatch",
  "parent":"2f2255ed98bbab5822d4b5b58eee862bbecd59f2",
  "fix":"b50e3247bc2c6030b26d91c262b5962c51d37242",
  "path":"scripts/verify_gha_assignment_receipt.py",
  "before_blob":"3e074559ce5ba0892a72a4f66f20a91e677dd2ba",
  "after_blob":"1eb60fdfddf03c454cfb1d5f08a951623ad31058",
  "evidence_tier":"CALIBRATION_ONLY_R5"},
 {"id":"A2","repo":"SemperSupra/agent-dispatch",
  "parent":"0cceff6062825e7b3ca6781eaaf5dafc3294d690",
  "fix":"2dae1f3c8178b9a7725170b6b590af97d61d0e0e",
  "path":"qualification/cre/renewable_recovery/operate.py",
  "before_blob":"553a3b56f72e20077d4778bd634c664260b160a4",
  "after_blob":"ea8367c62de66877f0a2ecd93b593d09b4ee8dba",
  "evidence_tier":"CALIBRATION_ONLY_R6"},
 {"id":"B1","repo":"mark-e-deyoung/winebot-contracts",
  "parent":"afd270de3afa3af600887af7fc31d3029f35fbf4",
  "fix":"205666f7f0235cb0fc51ca8a5af84f9f67831a74",
  "path":".github/workflows/conformance-dashboard.yaml",
  "before_blob":"db4846d54669c62d59349babf34b8e9aa44f164e",
  "after_blob":"fa77674dc1f45c858e5e1accdfead60f7d8ca417",
  "evidence_tier":"NEW_STRUCTURAL_NO_PAGES_RUNTIME"},
 {"id":"B2","repo":"mark-e-deyoung/winebot-contracts",
  "parent":"83bfb73aee7389724e911f0c9030785178cb2da4",
  "fix":"a1e247df00e2409265e1effa50f89d25dca4f545",
  "path":"tests/conformance/run_conformance.py",
  "before_blob":"bc6c67162de765f0aeec25fd1248ade2d71de0c6",
  "after_blob":"2ab374574528183ca014e4411cd1f70f6dcf0fef",
  "evidence_tier":"NEW_STRUCTURAL_NO_LIVE_API"}
]

def run(args,cwd,timeout=60):
 p=subprocess.run(args,cwd=cwd,stdin=subprocess.DEVNULL,
                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
 if p.returncode:
  raise RuntimeError("HISTORICAL_SOURCE_FETCH_OR_IDENTITY_FAILED:"+args[0]+":"+p.stderr.decode("utf8","replace")[-180:])
 return p.stdout

def git(cwd,*args):
 return run(["git",*args],cwd).decode("utf8","replace").strip()

def repository_checkout(tmp,repo,fixes):
 root=tmp/repo.replace("/","_")
 root.mkdir()
 git(root,"init","-q")
 git(root,"remote","add","origin","https://github.com/"+repo+".git")
 for commit in fixes:
  run(["git","-c","protocol.version=2","fetch","--no-tags","--depth=2","origin",commit],root,timeout=100)
 return root

def fetch_cases(tmp):
 grouped={}
 for c in CASES: grouped.setdefault(c["repo"],[]).append(c["fix"])
 roots={name:repository_checkout(tmp,name,commits) for name,commits in grouped.items()}
 out={}
 for case in CASES:
  root=roots[case["repo"]]
  got=git(root,"rev-list","--parents","-n","1",case["fix"]).split()
  if got != [case["fix"],case["parent"]]:
   raise RuntimeError("HISTORICAL_PARENT_MISMATCH:"+case["id"])
  blobs={}
  for tag,ref,pin in (("before",case["parent"],case["before_blob"]),
                       ("after",case["fix"],case["after_blob"])):
   if git(root,"rev-parse",ref+":"+case["path"])!=pin:
    raise RuntimeError("HISTORICAL_BLOB_MISMATCH:"+case["id"]+":"+tag)
   raw=run(["git","show",ref+":"+case["path"]],root)
   blobs[tag]=raw.decode("utf8")
  out[case["id"]]=blobs
 return out

def lexical(case,source):
 if case=="A1":return "trusted_native_created_at" in source
 if case=="A2":return "hash-object" in source and "--no-filters" in source
 if case=="B1":return "WINEBOT_CONTRACTS_PAGES_ENABLED" in source
 if case=="B2":return all(x in source for x in ("400","422","500","429"))
 raise ValueError("UNKNOWN_CASE")

def call_matches(node,root,attr):
 return (isinstance(node,ast.Call)
         and isinstance(node.func,ast.Attribute)
         and isinstance(node.func.value,ast.Name)
         and node.func.value.id==root and node.func.attr==attr)

def functions(module,name):
 return [n for n in module.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))
         and n.name==name]

def contextual(case,source):
 if case=="B1":
  lines=source.splitlines()
  deploy=None
  for i,line in enumerate(lines):
   if re.fullmatch(r"  deploy:\s*",line):deploy=i
  if deploy is None:return False
  block=[]
  for line in lines[deploy+1:]:
   if re.match(r"  [a-zA-Z0-9_-]+:\s*$",line):break
   block.append(line)
  return any(re.fullmatch(r"\s{4}if:\s*\$\{\{\s*vars\.WINEBOT_CONTRACTS_PAGES_ENABLED\s*==\s*'true'\s*\}\}\s*",line) for line in block)
 module=ast.parse(source)
 if case=="A1":
  matches=functions(module,"evaluate")
  if len(matches)!=1:return False
  fn=matches[0]
  has_arg="trusted_native_created_at" in [n.arg for n in fn.args.kwonlyargs]
  tokens={n.value for n in ast.walk(fn) if isinstance(n,ast.Constant) and isinstance(n.value,str)}
  return has_arg and {"AMBIGUOUS_TRUSTED_TIME","NATIVE_CREATED_AT_INVALID"}.issubset(tokens) and any(
    call_matches(n,"assignment","_timestamp") for n in ast.walk(fn))
 if case=="A2":
  matches=functions(module,"source_check")
  if len(matches)!=1:return False
  arg_sets=[]
  for n in ast.walk(matches[0]):
   if call_matches(n,"",""):
    pass
   if call_matches(n,"",""):pass
   if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="query":
    arg_sets.append([x.value for x in n.args if isinstance(x,ast.Constant)])
  return (any(args[:2]==["git","ls-files"] and "--stage" in args for args in arg_sets)
          and any(args[:2]==["git","hash-object"] and "--no-filters" in args for args in arg_sets))
 if case=="B2":
  matches=functions(module,"run")
  if len(matches)!=1:return False
  statuses={}
  for n in ast.walk(matches[0]):
   if not (isinstance(n,ast.Call) and isinstance(n.func,ast.Name)
           and n.func.id=="test" and len(n.args)>=2
           and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str)):continue
   name=n.args[0].value
   condition=n.args[1]
   if not (isinstance(condition,ast.Compare) and len(condition.ops)==1
           and isinstance(condition.left,ast.Name) and condition.left.id=="s"):continue
   if isinstance(condition.ops[0],ast.In):
    try:values=set(ast.literal_eval(condition.comparators[0]))
    except (ValueError,TypeError):continue
   elif isinstance(condition.ops[0],ast.Eq):
    try:values={ast.literal_eval(condition.comparators[0])}
    except (ValueError,TypeError):continue
   else:continue
   statuses[name]=values
  expected={
    "POST /input/mouse/click":{400,422,500},
    "POST /input/key":{400,422,500},
  }
  for prefix,required in expected.items():
   if not any(k.startswith(prefix) and required.issubset(v) for k,v in statuses.items()):
    return False
  return any(k.startswith("GET /screenshot") and 429 in v for k,v in statuses.items())
 raise ValueError("UNKNOWN_CASE")

def evaluate(case,source,oracle):
 if oracle=="lexical":return lexical(case,source)
 return contextual(case,source)

def candidate_checkout(expected_sha=None):
 """Check physical worktree, Git index and actual commit against event PR head."""
 root=Path(__file__).resolve().parents[2]
 expected=expected_sha if expected_sha is not None else os.environ.get("EXPECTED_CANDIDATE_SHA","")
 if not re.fullmatch(r"[0-9a-f]{40}",expected):
  raise RuntimeError("EXPECTED_CANDIDATE_SHA_INVALID")
 def command(*args):
  p=subprocess.run(["git",*args],cwd=root,capture_output=True,text=True,check=False,timeout=10)
  if p.returncode:raise RuntimeError("CHECKOUT_GIT_QUERY_FAILED")
  return p.stdout.strip()
 observed=command("rev-parse","HEAD")
 if observed!=expected:raise RuntimeError("CHECKOUT_MISMATCH")
 paths=("experiments/method_trials_r7/run.py",
        "experiments/method_trials_r7/challenge.py",
        ".github/workflows/method-factorial-r7.yml")
 for path in paths:
  index_blob=command("rev-parse","HEAD:"+path)
  worktree_blob=command("hash-object","--no-filters","--",path)
  if not re.fullmatch(r"[0-9a-f]{40}",index_blob) or worktree_blob!=index_blob:
   raise RuntimeError("CHECKOUT_SOURCE_BYTES_DRIFT:"+path)
 return {"actual_checkout_sha":observed,"expected_pr_head_sha":expected,
         "github_event_sha":os.getenv("GITHUB_SHA"),
         "source_scope_verified":True}

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--out",default=".method-trials/r7.json")
 opts=ap.parse_args()
 provenance=candidate_checkout()
 # Explicit negative control: a wrong expected commit must fail closed.
 try:
  candidate_checkout("0"*40)
 except RuntimeError as exc:
  if str(exc)!="CHECKOUT_MISMATCH":raise
 else:
  raise RuntimeError("CHECKOUT_NEGATIVE_CONTROL_FAILED")
 start=time.perf_counter()
 with tempfile.TemporaryDirectory(prefix="r7-paired-historical-") as tmp:
  fetched=fetch_cases(Path(tmp))
 fetch_seconds=time.perf_counter()-start
 arms=[]
 for method in ("single-snapshot","paired-historical"):
  for oracle in ("lexical","contextual"):
   rows=[]
   begin=time.perf_counter()
   for c in CASES:
    case=c["id"]
    inputs=fetched[case]
    tick=time.perf_counter()
    after=evaluate(case,inputs["after"],oracle)
    before=evaluate(case,inputs["before"],oracle) if method=="paired-historical" else None
    # Deliberate no-differential control using identical after source.
    repeat=evaluate(case,inputs["after"],oracle) if method=="paired-historical" else None
    rows.append({"id":case,"repo":c["repo"],"tier":c["evidence_tier"],
      "after_meets_structural_rule":after,
      "before_meets_structural_rule":before,
      "no_change_control":(after==repeat) if method=="paired-historical" else None,
      "historical_delta_observed":(not before and after) if before is not None else None,
      "probes_executed":3 if method=="paired-historical" else 1,
      "probe_elapsed_ms":round((time.perf_counter()-tick)*1000,4)})
   arms.append({"method":method,"oracle":oracle,
      "cases":rows,
      "after_conformant":sum(x["after_meets_structural_rule"] for x in rows),
      "paired_differentials":sum(x["historical_delta_observed"] is True for x in rows),
      "no_change_controls_pass":sum(x["no_change_control"] is True for x in rows),
      "probes":sum(x["probes_executed"] for x in rows),
      "eval_elapsed_ms":round((time.perf_counter()-begin)*1000,4)})
 valid=(len(arms)==4 and all(len(a["cases"])==4 for a in arms)
         and all(a["after_conformant"]==4 for a in arms)
         and all(a["paired_differentials"]==4 and a["no_change_controls_pass"]==4
                 for a in arms if a["method"]=="paired-historical"))
 record={
  "schema":"r7-factorial-method-feasibility/v1",
  "classification":"FEASIBILITY_EXECUTED" if valid else "FEASIBILITY_FAILED",
  "methodology_claim":"NO_METHOD_SUPERIORITY_OR_CAUSAL_EFFECT_CLAIM",
  "proof_strength":"STATIC_SOURCE_SEMANTICS_NOT_RUNTIME_QUALIFICATION",
  "source_known_to_author":True,"blinded":False,"held_out":False,
  "subject_count":4,"repo_count":2,
  "native_run_id":os.getenv("GITHUB_RUN_ID"),
  "native_checkout":provenance["actual_checkout_sha"],
  "checkout_provenance":provenance,
  "negative_checkout_control":"REJECTED_MISMATCH",
  "python":platform.python_version(),
  "environment":os.getenv("ImageOS"),
  "historical_sources":[{k:v for k,v in c.items() if k!="evidence_tier"} for c in CASES],
  "fetch_seconds":round(fetch_seconds,4),
  "total_seconds":round(time.perf_counter()-start,4),
  "arms":arms,
  "limitations":["Two A units are previously exposed R5/R6 calibration families.",
                 "Two B units are new structural-source witnesses, not provider runtime observations.",
                 "Oracles were authored after reading historical correction descriptions.",
                 "A source marker may be present while deployed behavior is absent.",
                 "Single-version has N/A historical-delta outcomes, never zero.",
                 "Shared source ancestry, same author/evaluator, tiny purposive sample.",
                 "No development or independent reviewer cost was measured.",
                 "Native GitHub provider actions and real product functions were not invoked."]}
 raw=json.dumps(record,sort_keys=True,indent=2)+"\n"
 dest=Path(opts.out)
 dest.parent.mkdir(parents=True,exist_ok=True)
 dest.write_text(raw)
 print("R7_RECEIPT "+json.dumps(record,sort_keys=True,separators=(",",":")))
 print("R7_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
 return 0 if valid else 1

if __name__=="__main__":
 raise SystemExit(main())
