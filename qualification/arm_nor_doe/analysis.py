#!/usr/bin/env python3
"""Analyze four runner-cluster means for the prespecified paired wall-time contrast."""
import argparse
import json
from pathlib import Path
import math
import statistics
from doe import order, BLOCKS

def need(ok, reason):
    if not ok:
        raise ValueError(reason)
def analyze(rows):
    need(len(rows)==4 and {r["slot"] for r in rows}==set(range(4)), "four unique runner slots required")
    per_runner=[]
    for r in rows:
        slot=r["slot"]
        need(r["schema"]=="generic-nor-serial-parallel-doe/v1" and r["seed"]==20261223+slot, "design identity")
        expected=[(-1,"serial",True),(-1,"parallel",True)]+[(b,m,False) for b,pair in enumerate(order(slot)) for m in pair]
        need([(x["block"],x["mode"],x["warmup"]) for x in r["rounds"]]==expected, "missing or reordered rounds")
        need(r["kernel_source"]=="adc218676eef25575469234709c2d87185ca223a", "source")
        measured={}
        for x in r["rounds"]:
            need(x["cases"]=={"positive":"PASS_SCOPED","negative":"PASS_EXPECTED_NEGATIVE"}, "functional gate")
            need(math.isfinite(x["wall_seconds"]) and x["wall_seconds"]>0, "wall time")
            for key in ("child_user_seconds","child_system_seconds"):
                need(math.isfinite(x[key]) and x[key]>=0, "CPU time")
            if not x["warmup"]:
                measured[x["block"],x["mode"]]=x["wall_seconds"]
        logs=[math.log(measured[b,"parallel"]/measured[b,"serial"]) for b in range(BLOCKS)]
        per_runner.append({"slot":slot,"paired_log_ratios":logs,"mean_log_ratio":statistics.mean(logs)})
    means=[r["mean_log_ratio"] for r in per_runner]
    center=statistics.mean(means)
    margin=3.182446305*statistics.stdev(means)/math.sqrt(4)
    return {"paired_blocks":24,"runner_clusters":4,
            "geometric_mean_parallel_over_serial":math.exp(center),
            "conditional_cluster_t_95_interval":[math.exp(center-margin),math.exp(center+margin)],
            "runner_details":per_runner,
            "scope":"Reference guest batch wall time only. Small-cluster conditional interval; host placement independence unknown. Not native/total virtualization tax."}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("measurements",type=Path,nargs=4)
    a=p.parse_args()
    print(json.dumps(analyze([json.loads(f.read_text()) for f in a.measurements]),indent=2))
