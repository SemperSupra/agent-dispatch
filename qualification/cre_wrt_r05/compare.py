#!/usr/bin/env python3
"""Compare actual target DTB with real QEMU ARM virt DTB; no board fidelity claims."""
import collections
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(os.getenv("CRE_ARM_COMPARE_WORK","/tmp/cre-arm-compare"))
ROOT.mkdir(parents=True,exist_ok=True)
qdtb=ROOT/"qemu-virt.dtb"
report={"schema":"cre-vdev-qemu-arm-compatibility-r05-v1","claim_ceiling":"DTB_TOPOLOGY_COMPARISON_ONLY","wrt_firmware_executed":False,
        "actual_marvell_board_emulated":False,"native_cre_runtime_connected":False,
        "verdict":"NOT_RUN","counts":{}}

def run(argv):
    return subprocess.run(argv,capture_output=True,text=True,timeout=75)

def prop(path,node,key):
    r=run(["fdtget","-t","s",str(path),node,key])
    return r.stdout.strip().split() if r.returncode==0 else []

def scan(path):
    nodes={}
    queue=["/"]
    while queue:
        node=queue.pop(0)
        cs=prop(path,node,"compatible")
        if cs:
            nodes[node]=cs
        r=run(["fdtget","-l",str(path),node])
        if r.returncode==0:
            for child in r.stdout.splitlines():
                queue.append(("/" if node=="/" else node+"/")+child)
    return nodes

try:
    target=ROOT/"target"/"board.dtb"
    if not target.exists():
        raise RuntimeError("target DTB not built; source intake gate failed")
    q=run(["qemu-system-arm","-M","virt,dumpdtb="+str(qdtb),"-cpu","cortex-a15",
           "-m","512","-nodefaults","-display","none","-serial","none","-monitor","none"])
    if not qdtb.exists() or qdtb.stat().st_size<512:
        raise RuntimeError("QEMU failed to emit ARM virt DTB: "+q.stderr[-450:])
    t=scan(target);v=scan(qdtb)
    target_set=set(c for arr in t.values() for c in arr)
    virt_set=set(c for arr in v.values() for c in arr)
    shared=sorted(target_set & virt_set)
    only_target=sorted(target_set - virt_set)
    only_virt=sorted(virt_set - target_set)
    report["target"]={"identity":"linksys,rango","dtb_sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"compatible_nodes":len(t)}
    report["qemu_virt"]={"dtb_sha256":hashlib.sha256(qdtb.read_bytes()).hexdigest(),"compatible_nodes":len(v),
                         "version":run(["qemu-system-arm","--version"]).stdout.splitlines()[0]}
    report["compatibility"]={"shared_compatibles":shared,"target_only_compatibles":only_target,
                             "qemu_only_compatibles":only_virt,
                             "board_identity_present_in_qemu":"linksys,rango" in virt_set,
                             "strict_equivalence_claim":False}
    report["peripherals"]={"target_nodes":t,"qemu_nodes":v}
    # Explicit negative: generic virt must not advertise the Linksys model.
    report["verdict"]="PASS_DEVICE_TOPOLOGY_GAP_ONLY" if len(t)>30 and len(v)>5 and "linksys,rango" not in virt_set else "FAIL_INVALID_TOPOLOGY_OR_IDENTITY"
except Exception as ex:
    report["verdict"]="FAIL_SETUP_OR_TOPOLOGY"
    report["error"]={"type":type(ex).__name__,"message":str(ex)[:650]}
finally:
    (ROOT/"compatibility.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":report["verdict"],"target":report.get("target",{}).get("compatible_nodes"),
                      "virt":report.get("qemu_virt",{}).get("compatible_nodes"),
                      "shared":len(report.get("compatibility",{}).get("shared_compatibles",[]))}))
sys.exit(0 if report["verdict"]=="PASS_DEVICE_TOPOLOGY_GAP_ONLY" else 1)
