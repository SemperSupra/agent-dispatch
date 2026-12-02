#!/usr/bin/env python3
"""Actual candidate DMA observation, independent guest-memory readbacks.
The experimental submission always remains blocked; no scheduler claim.
"""
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import sys
sys.dont_write_bytecode=True
src=pathlib.Path(__file__).resolve().parents[1]/"cre_gpu_r68_r69"/"probe.py"
spec=importlib.util.spec_from_file_location("r68",src)
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
PAGE=0x80010000
BASE=0x20080010
TSG=(2<<26)|(128<<18)|(3<<14)|0x2000|5

def require(test,why):
    if not test: raise RuntimeError(str(why))
def fingerprint(words):
    h=14695981039346656037
    for b in struct.pack("<"+"I"*len(words),*words):
        h=((h^b)*1099511628211)&((1<<64)-1)
    return "%016x"%h
def model(label,page,enabled=True):
    n=r.Native("r72-"+label)
    path=r.OUT/("r72-"+label+".log")
    n.argv += ["-d","guest_errors","-D",str(path)]
    if enabled:n.argv += ["-global","driver=tegra.gpu,property=cre-r70-empty-runlist,value=on"]
    if page:n.argv += ["-global","driver=tegra.gpu,property=cre-r72-runlist-page,value="+str(page)]
    return n,path
def check_props(n,page,enabled):
    require(n.cmd("qom-get",{"path":n.gpu,"property":"cre-r70-empty-runlist"}) is enabled,"R70 property")
    require(n.cmd("qom-get",{"path":n.gpu,"property":"cre-r72-runlist-page"})==page,"R72 page")
def gates(n):
    n.set("en_stall",1);n.set("mask_stall",0x100);n.set("fifo_en0",0x40000000)
def markers(path):
    return [l.strip() for l in path.read_text(errors="replace").splitlines() if l.startswith("CRE_R72 ")]
def run():
    rows={}
    cases=[
        ("channel7",PAGE,BASE,1,[7,0],"valid",True),
        ("channel11",PAGE,BASE,1,[11,0],"valid",True),
        ("tsg",PAGE,BASE,3,[TSG,0,7,0,11,0],"valid",True),
        ("reserved",PAGE,BASE,1,[7,1],"invalid",True),
        ("truncated",PAGE,BASE,2,[TSG,0,7,0],"invalid",True),
        ("max_entries",PAGE,BASE,16,[x for i in range(16) for x in (i,0)],"valid",True),
        ("too_many",PAGE,BASE,17,[7,0],"command",True),
        ("other_engine",PAGE,BASE,0x100001,[7,0],"command",True),
        ("other_aperture",PAGE,0x30080010,1,[7,0],"aperture",True),
        ("wrong_page",PAGE,BASE+1,1,[7,0],"page_mismatch",True),
        ("misaligned_host",PAGE+1,BASE,1,[7,0],"host_page",True),
        ("mmio_page",0x57000000,0x20057000,1,[],"host_page",True),
        ("unmapped_page",0xc0000000,0x200c0000,1,[],"region",True),
        ("no_page",0,BASE,1,[7,0],"silent",True),
        ("default_off",PAGE,BASE,1,[7,0],"silent",False),
    ]
    for label,page,base,cmd,words,outcome,enabled in cases:
        n,log=model(label,page,enabled)
        with n:
            check_props(n,page,enabled);gates(n)
            for i,val in enumerate(words):n.wr(PAGE+4*i,val)
            before=[n.rd(PAGE+4*i) for i in range(len(words))]
            require(before==words,"staging")
            n.set("base",base)
            observed=n.window(lambda:n.set("submit",cmd))
            after=[n.rd(PAGE+4*i) for i in range(len(words))]
            require(after==before,(label,"guest RAM changed"))
            require(observed["irq"]==[],(label,observed))
            v=observed["values"]
            require(v["runlist"]==v["fifo"]==v["mc_stall"]==0,(label,v))
            require(v["engine0"]==(0x100000 if enabled else 0),(label,v))
            if label=="channel7":
                # A second request in the same blocked epoch cannot fetch.
                n.wr(PAGE,11)
                again=n.window(lambda:n.set("submit",1))
                require(again["irq"]==[] and again["values"]["engine0"]==0x100000,again)
        observed_markers=markers(log)
        if outcome in ("valid","invalid"):
            expected=["CRE_R72 fetched bytes=%d shape=%s fingerprint=%s"%(8*cmd,outcome,fingerprint(words))]
            if label=="channel7":expected.append("CRE_R72 refused reason=sticky")
        elif outcome=="silent":expected=[]
        else:expected=["CRE_R72 refused reason="+outcome]
        require(observed_markers==expected,(label,observed_markers,expected))
        rows[label]={"page":page,"base":base,"command":cmd,"expected":outcome,"observed":observed,
                     "guest_words_before":before,"guest_words_after":after,"markers":observed_markers}
        print("R72",label,json.dumps({"markers":observed_markers,"engine":v["engine0"],"irq":observed["irq"]},sort_keys=True),flush=True)
    n,log=model("empty",PAGE)
    with n:
        check_props(n,PAGE,True);gates(n)
        w=n.window(lambda:n.set("submit",0))
        require(w["irq"]==[["raise",0]] and w["values"]["runlist"]==1,w)
        n.set("runlist",1)
        w2=n.window(lambda:n.set("fifo",0x40000000))
        require(w2["irq"]==[["lower",0]] and w2["values"]["fifo"]==0,w2)
    require(markers(log)==[],"empty command must not fetch")
    rows["empty"]={"observed":w,"ack":w2,"markers":[]}
    receipt={"schema":"cre.gpu.r72.native-bounded-fetch/1","binary_sha256":hashlib.sha256(pathlib.Path("qemu").read_bytes()).hexdigest(),
      "rows":rows,"native_cpu_paused":True,"fetch_only":True,"nonempty_completion":False,
      "channel_context_validated":False,"gpu_iommu_qualified":False,"physical_equivalence":False,
      "actual_driver_executed":False,"fingerprint":"FNV1a64 diagnostic only"}
    r.write_json("r72-receipt.json",receipt)
    print("R72_NATIVE_PASS",json.dumps({"scenarios":len(rows),"fetches":sum(sum(m.startswith("CRE_R72 fetched") for m in x["markers"]) for x in rows.values()),"binary_sha256":receipt["binary_sha256"]},sort_keys=True))
if __name__=="__main__":
    r.OUT.mkdir(exist_ok=True)
    run()
