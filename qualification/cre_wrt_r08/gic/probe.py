#!/usr/bin/env python3
"""Causal experiment: adapt ONLY DT GIC binding to QEMU virt hardware.

This is not a Marvell GIC device model. Any progress establishes a DT compatibility
shim, not hardware-compatible WRT firmware execution or a valid flashable DTB.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.request import Request, urlopen

ROOT=Path(os.environ.get("CRE_GIC_OUTPUT","/tmp/cre-wrt-r08-gic"))
ROOT.mkdir(parents=True,exist_ok=True)
SOURCE=ROOT/"target"/"board.dtb"
SHIM=ROOT/"gic-shim.dtb"
VIRT=ROOT/"virt.dtb"
OLD="/soc/internal-regs/interrupt-controller@d000"
NEW="/intc@8000000"
BASE="https://deb.debian.org/debian/dists/bookworm/main/installer-armhf/current/images/netboot/"
report={"schema":"cre-wrt-gic-dtb-shim-r08-v1",
        "claim_ceiling":"EXPERIMENTAL_DTB_COMPATIBILITY_SHIM_NOT_MARVELL_GIC",
        "target_board_emulated":False,"target_firmware_executed":False,
        "native_cre_runtime_connected":False,
        "experiment":"original Rango DTB versus single GIC DTB compatibility substitution",
        "verdict":"NOT_RUN"}
def run(cmd,check=True):
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
    if check and p.returncode!=0:
        raise RuntimeError("command "+cmd[0]+" failed: "+p.stderr[-350:])
    return p
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def prop(path,node,name):
    return [int(x,16) for x in run(["fdtget","-t","x",str(path),node,name]).stdout.split()]
def decode_reg(values,ac,sc):
    step=ac+sc
    if len(values)%step:
        raise RuntimeError("reg cells not aligned with address/size")
    ans=[]
    for i in range(0,len(values),step):
        a=0;s=0
        for c in values[i:i+ac]:a=a*(1<<32)+c
        for c in values[i+ac:i+step]:s=s*(1<<32)+c
        ans.append((a,s))
    return ans
def cells(value,n):
    if value<0 or value >= 1<<(32*n):
        raise ValueError("unrepresentable DTB address")
    return [(value>>(32*(n-i-1)))&0xffffffff for i in range(n)]
def get_file(name):
    with urlopen(Request(BASE+name,headers={"User-Agent":"CRE-WRT-GIC-shim-public/1"}),timeout=70) as stream:
        data=stream.read(32_000_001)
    if not 100_000<len(data)<=32_000_000:
        raise RuntimeError("kernel payload out of bounds")
    p=ROOT/name;p.write_bytes(data)
    return {"sha256":sha(p),"size":len(data),"url_mutable":True}
def boot(label,dtb):
    log=ROOT/(label+".serial.log")
    argv=["qemu-system-arm","-M","virt","-cpu","cortex-a15","-m","512",
          "-nodefaults","-display","none","-monitor","none","-serial","stdio",
          "-nic","none","-no-reboot","-kernel",str(ROOT/"vmlinuz"),
          "-initrd",str(ROOT/"initrd.gz"),
          "-append","console=ttyAMA0 earlycon=pl011,mmio,0x09000000 loglevel=7",
          "-dtb",str(dtb)]
    proc=None
    try:
        with log.open("w") as out:
            proc=subprocess.Popen(argv,stdout=out,stderr=subprocess.STDOUT)
            deadline=time.monotonic()+23
            while time.monotonic()<deadline:
                if proc.poll() is not None:break
                s=log.read_text(errors="replace")
                if "Kernel panic" in s or "Run /init as init process" in s:break
                time.sleep(0.2)
        s=log.read_text(errors="replace")
        pcs=re.findall(r"PC is at ([^\n\r]+)",s)
        faults=re.findall(r"Unhandled fault: ([^\n\r]+)",s)
        result={"label":label,"serial_sha256":sha(log),"serial_bytes":log.stat().st_size,
                "kernel_banner":"Linux version " in s,"gic_fault":any("gic_init_bases" in p for p in pcs),
                "clocksource":"clocksource:" in s,"init":"Run /init as init process" in s,
                "panic":"Kernel panic" in s,
                "pc_symbol":pcs[0][:150] if pcs else None,
                "first_fault":faults[0][:150] if faults else None}
        return result
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=4)
            except subprocess.TimeoutExpired: proc.kill();proc.wait(timeout=4)
try:
    if not SOURCE.exists():raise RuntimeError("missing compiled Rango target DTB")
    report["target_dtb_sha256"]=sha(SOURCE)
    p=run(["qemu-system-arm","-M",f"virt,dumpdtb={VIRT}","-cpu","cortex-a15",
           "-m","512","-nodefaults","-display","none","-serial","none","-monitor","none"])
    if not VIRT.exists():raise RuntimeError("QEMU did not emit its device tree")
    report["qemu_dtb_sha256"]=sha(VIRT)
    # Directly compare exact QEMU GIC physical regions to a root-level adapted GIC
    virt_ac=prop(VIRT,"/","#address-cells")[0]
    virt_sc=prop(VIRT,"/","#size-cells")[0]
    target_ac=prop(SOURCE,"/","#address-cells")[0]
    target_sc=prop(SOURCE,"/","#size-cells")[0]
    qregions=decode_reg(prop(VIRT,NEW,"reg"),virt_ac,virt_sc)
    if not 2<=len(qregions)<=4:
        raise RuntimeError("unexpected QEMU GIC register region count")
    original_phandle=prop(SOURCE,OLD,"phandle")[0]
    # Detect the original GIC address map, but DO NOT invent a Marvell peripheral.
    report["original_gic_register_cells"]=prop(SOURCE,OLD,"reg")
    report["qemu_gic_registers"]=[{"address":a,"size":s} for a,s in qregions]
    report["old_gic_phandle"]=original_phandle
    shutil.copyfile(SOURCE,SHIM)
    run(["fdtput","-t","s",str(SHIM),OLD,"status","disabled"])
    run(["fdtput","-d",str(SHIM),OLD,"phandle"])
    # Single replacement node; preserve original phandle so existing consumer refs
    # remain matched to the new interrupt controller.
    run(["fdtput","-c",str(SHIM),NEW])
    run(["fdtput","-t","s",str(SHIM),NEW,"compatible","arm,cortex-a15-gic"])
    run(["fdtput",str(SHIM),NEW,"interrupt-controller"])
    run(["fdtput","-t","x",str(SHIM),NEW,"#interrupt-cells","3"])
    run(["fdtput","-t","x",str(SHIM),NEW,"phandle",format(original_phandle,"x")])
    reg=[]
    for a,s in qregions:
        reg.extend(cells(a,target_ac)+cells(s,target_sc))
    run(["fdtput","-t","x",str(SHIM),NEW,"reg",*[format(c,"x") for c in reg]])
    if prop(SHIM,NEW,"phandle")!=[original_phandle]:
        raise RuntimeError("DTB phandle was not preserved")
    report["shim_dtb_sha256"]=sha(SHIM)
    report["images"]={n:get_file(n) for n in ("vmlinuz","initrd.gz")}
    report["qemu_version"]=run(["qemu-system-arm","--version"]).stdout.splitlines()[0]
    a=boot("original-rango",SOURCE)
    b=boot("adapted-gic",SHIM)
    report["experiments"]=[a,b]
    if not a["kernel_banner"] or not a["gic_fault"] or not a["panic"]:
        raise RuntimeError("original did not reproduce GIC initialization fault")
    if b["gic_fault"]:
        report["verdict"]="FAIL_GIC_FAULT_NOT_CLEARED"
    else:
        report["verdict"]="PASS_GIC_FIRST_FAULT_CLEARED_ONLY"
        report["next_observation"]={"init":b["init"],"panic":b["panic"],"first_fault":b["first_fault"],
                                    "pc_symbol":b["pc_symbol"],
                                    "interpretation":"GIC fault removed in modified device tree; no Marvell GIC emulation"}
except Exception as exc:
    report["verdict"]="BLOCKED_SETUP_OR_HYPOTHESIS"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:750]}
finally:
    for n in ("vmlinuz","initrd.gz"):
        (ROOT/n).unlink(missing_ok=True)
    (ROOT/"gic-probe.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"experiments":report.get("experiments",[]),
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_GIC_FIRST_FAULT_CLEARED_ONLY" else 1)
