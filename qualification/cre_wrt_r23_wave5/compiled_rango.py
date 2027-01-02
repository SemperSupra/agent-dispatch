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
        "claim_ceiling":"ACTUAL_COMPILED_UPSTREAM_DTB_GEOMETRY_ONLY",
        "actual_image_built":False,"physical_device_accessed":False,
        "device_write":False,"firmware_executed":False,"boot_environment_changed":False,
        "firmware_replaced":False,"verdict":"NOT_RUN"}

def fdt(*args,required=True):
    p=subprocess.run(["fdtget",*args],capture_output=True,text=True,timeout=10)
    if p.returncode:
        if required: raise ValueError("fdtget failed")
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
    raw=FACT.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="53af70bba10a536829fe58f4459389a4cfdb97f6b7a30869f4bf183b885782aa"
    facts=json.loads(raw)["board"]
    top=(ROOT/"linux"/facts["path"]).read_bytes()
    git=hashlib.sha1(("blob "+str(len(top))+"\0").encode()+top).hexdigest()
    assert git==facts["blob"]
    assert prop("/","model")=="Linksys WRT3200ACM"
    assert "linksys,rango" in prop("/","compatible").split()
    fixed=[n for n in walk("/") if prop(n,"compatible",required=False)=="fixed-partitions"]
    assert len(fixed)==1
    parent=fixed[0]
    assert prop(parent,"#address-cells","x")=="1" and prop(parent,"#size-cells","x")=="1"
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
    assert sorted(found,key=lambda x:x["label"])==expected
    by={p["label"]:p for p in found}
    overlaps=[]
    for i,a in enumerate(found):
        assert a["size"]>0 and a["start"]+a["size"]<=256*1024*1024
        for b in found[i+1:]:
            if a["start"]<b["start"]+b["size"] and b["start"]<a["start"]+a["size"]:
                overlaps.append(sorted((a["label"],b["label"])))
    assert sorted(overlaps)==[["kernel1","rootfs1"],["kernel2","rootfs2"]]
    mismatch=sorted(x["label"] for x in found if int(x["node"],16)!=x["start"])
    assert mismatch==["unused_area"]
    report.update({"source_blob_sha1":git,
                   "compiled_dtb_sha256":hashlib.sha256(DTB.read_bytes()).hexdigest(),
                   "partition_count":len(found),"intentional_overlaps":overlaps,
                   "source_read_only_labels":sorted(x["label"] for x in found if x["source_read_only"]),
                   "unit_address_reg_disagreements":mismatch,
                   "compiled_geometry_matches_source_projection":True,
                   "verdict":"PASS_COMPILED_RANGO_PARTITION_GEOMETRY"})

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
