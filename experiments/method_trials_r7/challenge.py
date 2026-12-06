#!/usr/bin/env python3
"""R7b: post-result lexical decoy negatives, not held-out efficacy."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import platform
import sys
import time
import os
import tempfile

import run as r7

# These four cases and expectations were registered in the qualification
# DLE *after R7* but before writing this code. They are intentionally
# synthetic challenge controls, not naturally sampled historical faults.
DECOYS={
 "A1":"\n# trusted_native_created_at is just a misleading comment\n",
 "A2":"\n# hash-object --no-filters only appears in this comment\n",
 "B1":"\n# WINEBOT_CONTRACTS_PAGES_ENABLED not within deploy job\n",
 "B2":"\n# 400 422 500 429 just a comment, not accepted status list\n",
}

def main():
 provenance=r7.candidate_checkout()
 start=time.perf_counter()
 with tempfile.TemporaryDirectory(prefix="r7b-comments-") as temp:
  snapshots=r7.fetch_cases(Path(temp))
 observations=[]
 for oracle in ("lexical","contextual"):
  for spec in r7.CASES:
   case=spec["id"]
   base=snapshots[case]["before"]
   fixed=snapshots[case]["after"]
   decoy=base+DECOYS[case]
   begin=time.perf_counter()
   candidate=r7.evaluate(case,decoy,oracle)
   positive=r7.evaluate(case,fixed,oracle)
   unmodified=r7.evaluate(case,base,oracle)
   observations.append({
    "id":case,"oracle":oracle,"historical_pre_compliant":unmodified,
    "decoy_compliant":candidate,"fixed_compliant":positive,
    "expected_decoy_compliant":False,
    "decoy_correct":candidate is False,
    "positive_correct":positive is True,
    "calls":3,
    "eval_elapsed_ms":round((time.perf_counter()-begin)*1000,4)
   })
 lexical=[x for x in observations if x["oracle"]=="lexical"]
 contextual=[x for x in observations if x["oracle"]=="contextual"]
 valid=(len(observations)==8 and
        all(x["fixed_compliant"] for x in observations) and
        all(x["historical_pre_compliant"] is False for x in observations) and
        all(x["decoy_compliant"] is True for x in lexical) and
        all(x["decoy_compliant"] is False for x in contextual))
 record={
  "schema":"r7b-post-result-decoy-specificity/v1",
  "classification":"EXECUTED_EXPLORATORY" if valid else "EXECUTED_FAILED",
  "native_run_id":os.getenv("GITHUB_RUN_ID"),
  "checkout":provenance["actual_checkout_sha"],
  "checkout_provenance":provenance,
  "python":platform.python_version(),"image":os.getenv("ImageOS"),
  "cases":observations,
  "summary":{"families":4,"repositories":2,
             "lexical_decoy_false_positives":sum(not x["decoy_correct"] for x in lexical),
             "contextual_decoy_false_positives":sum(not x["decoy_correct"] for x in contextual),
             "total_evaluator_calls":sum(x["calls"] for x in observations)},
  "elapsed_seconds":round(time.perf_counter()-start,4),
  "limitations":["Synthetic decoys written after the first R7 run, not held-out.",
                 "Sources and repair descriptions were previously inspected.",
                 "Source-level AST/job-scope checks are not runtime provider or deployed-service proof.",
                 "Only one artificial decoy per historical family.",
                 "No actual actor independence or reviewer-time measurement."]
 }
 raw=json.dumps(record,sort_keys=True,indent=2)+"\n"
 out=Path(".method-trials/r7b.json")
 out.parent.mkdir(parents=True,exist_ok=True)
 out.write_text(raw)
 print("R7B_RECEIPT "+json.dumps(record,sort_keys=True,separators=(",",":")))
 print("R7B_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
 return 0 if valid else 1

if __name__=="__main__":
 raise SystemExit(main())
