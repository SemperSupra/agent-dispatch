#!/usr/bin/env python3
"""Compare compiled upstream Rango DTB with previously qualified source facts.

No physical NAND, boot environment, actual image creation or device writes.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(os.environ["CRE_BOARD_WORK"])
DTB=ROOT/"board.dtb"
FACT=Path("donor-command/qualification/cre_wrt_r23_wave4/source_facts.json")
OUT=Path("out-compiled-rango")
OUT.mkdir(exist_ok=True)
report={"schema":"rdte.rango.compiled-board-contract/1",
        "claim_ceiling":"COMPILED_DTB_GEOMETRY_AND_NON_SLOT_OVERLAP_REFUSAL_ONLY",
        "actual_image_built":False,"physical_device_accessed":False,
        "device_write":False,"firmware_executed":False,"boot_environment_changed":False,
        "firmware_replaced":False,"release_admissible":False,"non_slot_write_admitted":False,"verdict":"NOT_RUN"}

def fdt(*args,required=True):
    p=subprocess.run(["fdtget",*args],capture_output=True,text=True,timeout=10)
    if p.returncode:
        if required: raise ValueError("fdtget failed: "+repr(args[-2:])+" "+p.stderr.strip()[:120])
        return None
    return p.stdout.strip()

def children(node):
    return fdt("-l",str(DTB),node).splitlines()

def prop(node,key,kind="s",required=True):
    return fdt("-t",kind,str(DTB),node,key,required=required)

def walk(node):
    yield node
    for ch in children(node):
        yield from walk(("/" if node=="/" else node+"/")+ch)

def main():
    report["stage"]="source_manifest_identity"
    raw=FACT.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="53af70bba10a536829fe58f4459389a4cfdb97f6b7a30869f4bf183b885782aa"
    facts=json.loads(raw)["board"]
    top=(ROOT/"linux"/facts["path"]).read_bytes()
    git=hashlib.sha1(("blob "+str(len(top))+"\0").encode()+top).hexdigest()
    report["source_blob_sha1"]=git
    assert git==facts["blob"], "upstream source object identity mismatch"
    report["stage"]="compiled_model_identity"
    report["compiled_dtb_sha256"]=hashlib.sha256(DTB.read_bytes()).hexdigest()
    assert prop("/","model")=="Linksys WRT3200ACM"
    assert "linksys,rango" in prop("/","compatible").split()
    report["stage"]="partition_parent_discovery"
    fixed=[n for n in walk("/") if prop(n,"compatible",required=False)=="fixed-partitions"]
    report["fixed_partition_parent_count"]=len(fixed)
    assert len(fixed)==1, "unexpected fixed partition parent count"
    parent=fixed[0]
    assert prop(parent,"#address-cells","x")=="1" and prop(parent,"#size-cells","x")=="1"
    report["stage"]="compiled_partition_extraction"
    found=[]
    for child in children(parent):
        node=parent+"/"+child
        label=prop(node,"label")
        reg=[int(v,16) for v in prop(node,"reg","x").split()]
        assert len(reg)==2
        props=fdt("-p",str(DTB),node).splitlines()
        assert child.startswith("partition@")
        found.append({"node":child.split("@",1)[1],"label":label,"start":reg[0],"size":reg[1],"source_read_only":"read-only" in props})
    expected=sorted(facts["partitions"],key=lambda x:x["label"])
    report["stage"]="compare_compiled_and_projected_rows"
    report["compiled_rows"]=sorted(found,key=lambda x:x["label"])
    if report["compiled_rows"]!=expected:
        report["expected_rows"]=expected
        raise AssertionError("compiled partition rows differ from source projection")
    report["stage"]="classify_overlaps"
    by={p["label"]:p for p in found}
    overlaps=[]
    details=[]
    for i,a in enumerate(found):
        assert a["size"]>0 and a["start"]+a["size"]<=256*1024*1024
        for b in found[i+1:]:
            if a["start"]<b["start"]+b["size"] and b["start"]<a["start"]+a["size"]:
                labels=sorted((a["label"],b["label"]))
                lo=max(a["start"],b["start"]); hi=min(a["start"]+a["size"],b["start"]+b["size"])
                overlaps.append(labels)
                details.append({"labels":labels,"start":hex(lo),"end_exclusive":hex(hi),"bytes":hi-lo})
    report["all_overlaps"]=details
    assert sorted(overlaps)==[["devinfo","unused_area"],["kernel1","rootfs1"],["kernel2","rootfs2"]], "unexpected overlap set"
    extra=next(x for x in details if x["labels"]==["devinfo","unused_area"])
    assert extra["bytes"]==262144 and by["devinfo"]["source_read_only"], "non-slot protection discrepancy"
    report["non_slot_overlap"]=extra
    report["stage"]="unit_address_and_refusal_controls"
    mismatch=sorted(x["label"] for x in found if int(x["node"],16)!=x["start"])
    assert mismatch==["unused_area"], "unit address discrepancy changed"
    # Pure interval admission checks only; every non-slot label remains denied.
    def admits(label,off,n):
        if label not in ("kernel1","kernel2") or off<0 or n<=0: return False
        p=by[label]
        if off+n>p["size"]: return False
        lo=p["start"]+off; hi=lo+n
        return not any(lo<r["start"]+r["size"] and r["start"]<hi for r in found if r["label"] not in ("kernel1","kernel2","rootfs1","rootfs2"))
    checks=[("unused_area",0,1,False),("unused_area",by["unused_area"]["size"]-262144,1,False),("devinfo",0,1,False),("u_env",0,1,False),("syscfg",0,1,False),("kernel1",0,1,True),("kernel2",0,1,True)]
    report["range_refusal_cases"]=[]
    for label,off,n,want in checks:
        got=admits(label,off,n)
        assert got==want, "range refusal mismatch"
        report["range_refusal_cases"].append({"label":label,"expected_admission":want,"observed_admission":got})
    report.update({"source_blob_sha1":git,
                   "compiled_dtb_sha256":hashlib.sha256(DTB.read_bytes()).hexdigest(),
                   "partition_count":len(found),"intentional_overlaps":[x for x in overlaps if x!=["devinfo","unused_area"]],
                   "source_read_only_labels":sorted(x["label"] for x in found if x["source_read_only"]),
                   "unit_address_reg_disagreements":mismatch,
                   "compiled_geometry_matches_source_projection":True,
                   "stage":"complete","verdict":"PASS_COMPILED_GEOMETRY_WITH_NON_SLOT_OVERLAP_REFUSAL"})

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
