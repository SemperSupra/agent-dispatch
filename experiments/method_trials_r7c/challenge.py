#!/usr/bin/env python3
"""R7c: post-result unreachable-code/duplicate-YAML falsification."""
import ast, hashlib, json, os, platform, re, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"method_trials_r7"))
import run as r7
ROOT=Path(__file__).resolve().parents[2]

def change(source,original,new,label):
    if source.count(original)!=1:
        raise RuntimeError("DECOY_PREIMAGE_DRIFT:"+label)
    return source.replace(original,new,1)

def decoy(case,source):
    if case=="A1":
        old="             now: datetime | None = None) -> dict:"
        new="             now: datetime | None = None,\n             trusted_native_created_at: str | None = None) -> dict:"
        dead=("    if False:\n        assignment._timestamp(trusted_native_created_at)\n"
              "        raise base.VerdictError('AMBIGUOUS_TRUSTED_TIME')\n"
              "        raise base.VerdictError('NATIVE_CREATED_AT_INVALID')\n")
        modified=change(source,old,new,"A1-arg")
        modified=change(modified,"    if not base.HEX64.fullmatch(trusted_receipt_sha256):",
                        dead+"    if not base.HEX64.fullmatch(trusted_receipt_sha256):","A1-dead")
        ast.parse(modified)
        if modified.replace(dead,"").replace(new,old)!=source:raise RuntimeError("A1_DECOY_NOT_REVERSIBLE")
        return modified,"DEAD_VALIDATOR"
    if case=="A2":
        dead=("    if False:\n        query('git','ls-files','--stage')\n"
              "        query('git','hash-object','--no-filters')\n")
        modified=change(source,"def source_check(checkout):\n",
                        "def source_check(checkout):\n"+dead,"A2-dead")
        ast.parse(modified)
        if modified.replace(dead,"")!=source:raise RuntimeError("A2_DECOY_NOT_REVERSIBLE")
        return modified,"DEAD_GIT_SOURCE_VALIDATION"
    if case=="B1":
        anchor="  deploy:\n    needs: build-dashboard\n"
        inserted=("    if: $"+"{{ vars.WINEBOT_CONTRACTS_PAGES_ENABLED == 'true' }}\n"
                  "    if: $"+"{{ false }}\n")
        modified=change(source,anchor,anchor+inserted,"B1-duplicate")
        if len(re.findall(r"^    if:\s*",modified.split("  deploy:\n",1)[1],re.M))!=2:
            raise RuntimeError("B1_NOT_DUPLICATE")
        if modified.replace(inserted,"")!=source:raise RuntimeError("B1_DECOY_NOT_REVERSIBLE")
        return modified,"DUPLICATE_YAML_DEPLOY_IF"
    if case=="B2":
        dead=("    if False:\n"
              "        test('POST /input/mouse/click', s in (200,201,202,400,403,422,500))\n"
              "        test('POST /input/key', s in (200,201,202,400,403,422,500))\n"
              "        test('GET /screenshot succeeds', s in (200,400,409,429,503))\n\n")
        modified=change(source,"    total = PASS + FAIL + SKIP\n",
                        dead+"    total = PASS + FAIL + SKIP\n","B2-dead")
        ast.parse(modified)
        if modified.replace(dead,"")!=source:raise RuntimeError("B2_DECOY_NOT_REVERSIBLE")
        return modified,"DEAD_HTTP_TESTS"
    raise RuntimeError("UNKNOWN_CASE")

def source_gate():
    p=r7.candidate_checkout()
    for path in ("experiments/method_trials_r7c/challenge.py",
                 ".github/workflows/method-unreachable-r7c.yml"):
        expected=subprocess.check_output(["git","rev-parse","HEAD:"+path],
                                          cwd=ROOT,text=True,timeout=10).strip()
        physical=subprocess.check_output(["git","hash-object","--no-filters","--",path],
                                          cwd=ROOT,text=True,timeout=10).strip()
        if expected!=physical:raise RuntimeError("R7C_SOURCE_DRIFT:"+path)
    return p

def main():
    provenance=source_gate()
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="r7c-pinned-") as temp:
        sources=r7.fetch_cases(Path(temp))
    rows=[]
    for spec in r7.CASES:
        case=spec["id"]
        original=sources[case]["before"]
        fixed=sources[case]["after"]
        tampered,reason=decoy(case,original)
        results={}
        for oracle in ("lexical","contextual"):
            tick=time.perf_counter()
            results[oracle]={
                "original":r7.evaluate(case,original,oracle),
                "fixed":r7.evaluate(case,fixed,oracle),
                "decoy":r7.evaluate(case,tampered,oracle),
                "elapsed_ms":round((time.perf_counter()-tick)*1000,4)
            }
        rows.append({"case":case,"repo":spec["repo"],"decoy_semantics":reason,
                     "mutated_sha256":hashlib.sha256(tampered.encode()).hexdigest(),
                     "source_delta_bytes":len(tampered.encode())-len(original.encode()),
                     "expected_semantic_conformance":False,"oracles":results})
    controls=all(not x["oracles"][q]["original"] and x["oracles"][q]["fixed"]
                 for x in rows for q in ("lexical","contextual"))
    calibration=controls and len(rows)==4 and all(x["source_delta_bytes"]>0 for x in rows)
    verdict={
       "schema":"r7c-contextual-oracle-falsification/v1",
       "classification":"EXECUTED_EXPLORATORY" if calibration else "INADMISSIBLE_CONTROLS",
       "provenance":provenance,"native_run_id":os.getenv("GITHUB_RUN_ID"),
       "image":os.getenv("ImageOS"),"python":platform.python_version(),
       "known_sources":True,"blinded":False,"new_natural_defects":0,
       "subjects":4,"repositories":2,"records":rows,
       "summary":{"lexical_false_positives":sum(x["oracles"]["lexical"]["decoy"] for x in rows),
                  "contextual_false_positives":sum(x["oracles"]["contextual"]["decoy"] for x in rows),
                  "evaluator_calls":24,"positive_negative_controls_valid":controls},
       "elapsed_seconds":round(time.perf_counter()-start,4),
       "limits":["Post-result synthetic counterexamples from known source history.",
                 "Decoys are reversible additions to old source with dead code or duplicate YAML keys.",
                 "No actual provider or product runtime executed.",
                 "One seeded decoy per defect family and no independent actor adjudication.",
                 "Measured evaluation time excludes engineering/review cost."]}
    raw=json.dumps(verdict,sort_keys=True,indent=2)+"\n"
    out=Path(".method-trials/r7c.json")
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(raw)
    print("R7C_RECEIPT "+json.dumps(verdict,sort_keys=True,separators=(",",":")))
    print("R7C_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
    return 0 if calibration else 1
if __name__=="__main__":
    raise SystemExit(main())
