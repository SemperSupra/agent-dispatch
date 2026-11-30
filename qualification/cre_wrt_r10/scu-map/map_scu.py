#!/usr/bin/env python3
"""Translate Rango DTB nested MBUS ranges to CPU physical peripheral addresses.

This is source/DTB address discovery, not behavior or QEMU model relocation.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(os.environ.get("CRE_SCU_WORK","/tmp/cre-wrt-r10-scu-map"))
DTB=ROOT/"target"/"board.dtb"
OUT=ROOT/"scu-physical-map.json"
TARGETS={
    "scu":"/soc/internal-regs/scu@c000",
    "global-timer":"/soc/internal-regs/timer@c200",
    "private-timer":"/soc/internal-regs/timer@c600",
    "gic":"/soc/internal-regs/interrupt-controller@d000",
    "mpic":"/soc/internal-regs/interrupt-controller@20a00",
}
report={"schema":"cre-wrt-r10-armada-peripheral-translation-v1",
        "claim_ceiling":"SOURCE_DTB_PHYSICAL_ADDRESSES_ONLY",
        "target_firmware_executed":False,
        "qemu_armada_model_connected":False,
        "physical_device_access":False,
        "nodes":{},"verdict":"NOT_RUN"}

def parent(path):
    return path.rsplit("/",1)[0] or "/"
def joined(cells):
    x=0
    for c in cells:x=(x<<32)|c
    return x
def get(path,name,required=True):
    cmd=["fdtget","-t","x",str(DTB),path,name]
    p=subprocess.run(cmd,text=True,capture_output=True,timeout=7)
    if p.returncode:
        if not required:return None
        raise RuntimeError(f"missing {path} {name}: {p.stderr.strip()[:150]}")
    return [int(x,16) for x in p.stdout.strip().split()]
def count(path,name):
    x=get(path,name)
    if len(x)!=1:raise ValueError("invalid # address/size cells")
    if x[0] not in (1,2):raise ValueError("unexpected 1/2-cell bus")
    return x[0]
def parse(cells,naddr,nsize):
    step=naddr+nsize
    if not cells or len(cells)%step:
        raise ValueError("malformed device reg")
    return [(joined(cells[i:i+naddr]),joined(cells[i+naddr:i+step]))
            for i in range(0,len(cells),step)]
def traverse(node,start,length):
    p=parent(node)
    steps=[]
    address=start
    while p!="/":
        pp=parent(p)
        ac=count(p,"#address-cells")
        pc=count(pp,"#address-cells")
        sc=count(p,"#size-cells")
        ranges=get(p,"ranges")
        width=ac+pc+sc
        if not ranges or len(ranges)%width:
            raise ValueError("malformed ranges at "+p)
        candidates=[]
        for i in range(0,len(ranges),width):
            a=joined(ranges[i:i+ac])
            b=joined(ranges[i+ac:i+ac+pc])
            size=joined(ranges[i+ac+pc:i+width])
            if a<=address and address-a+length<=size:
                candidates.append((a,b,size))
        if len(candidates)!=1:
            raise ValueError("ambiguous/unmapped MBUS address at "+p)
        a,b,size=candidates[0]
        after=b+(address-a)
        steps.append({"bus":p,"from":hex(address),"to":hex(after),
                      "window_from":hex(a),"window_to":hex(b),"window_size":hex(size)})
        address=after
        p=pp
    return address,steps

def main():
    if not DTB.exists():raise RuntimeError("missing R04 compiled target DTB")
    report["source_dtb_sha256"]=hashlib.sha256(DTB.read_bytes()).hexdigest()
    for key,path in TARGETS.items():
        p=parent(path)
        naddr=count(p,"#address-cells")
        nsize=count(p,"#size-cells")
        blocks=parse(get(path,"reg"),naddr,nsize)
        output=[]
        for start,length in blocks:
            phys,steps=traverse(path,start,length)
            output.append({"address":hex(phys),"length":hex(length),
                           "parent_bus_address":hex(start),"translation":steps})
        report["nodes"][key]={"path":path,"compatible":subprocess.run(
            ["fdtget","-t","s",str(DTB),path,"compatible"],capture_output=True,
            text=True,timeout=7).stdout.strip().split(),
            "windows":output}
    expected={"scu":"0xf100c000",
              "global-timer":"0xf100c200",
              "private-timer":"0xf100c600",
              "gic":"0xf100d000",
              "mpic":"0xf1020a00"}
    for key,addr in expected.items():
        if report["nodes"][key]["windows"][0]["address"]!=addr:
            raise AssertionError("unexpected Armada bus translation for "+key)
    report["qemu_donor"]={"machine":"vexpress-a9","scu_base":"0x1e000000",
                          "source":"qemu v8.2.2 hw/arm/vexpress.c + hw/cpu/a9mpcore.c",
                          "actual_scu_mmio_proven_in_prior_r09":True,
                          "mapping_matches_rango":False}
    report["verdict"]="PASS_TARGET_SCU_MBUS_MAPPING_ONLY"

try:
    main()
except Exception as e:
    report["verdict"]="BLOCKED_OR_MISMATCH"
    report["error"]={"type":type(e).__name__,"detail":str(e)[:450]}
finally:
    ROOT.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":report["verdict"],"addresses":{
        k:v["windows"][0]["address"] for k,v in report["nodes"].items()},
        "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_TARGET_SCU_MBUS_MAPPING_ONLY" else 1)
