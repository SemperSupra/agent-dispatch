#!/usr/bin/env python3
"""Follow-on MPIC boot-dependency falsification using a NON-FLASHABLE DTB shim.

The Rango SoC's real Marvell MPIC is NOT emulated by disabling its DT node.
This experiment only tests if that is the next early-init barrier.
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
from urllib.request import Request,urlopen

ROOT=Path(os.environ.get("CRE_MPIC_OUTPUT","/tmp/cre-wrt-r08-mpic"))
SHIM=ROOT/"gic-shim.dtb"
DISABLED=ROOT/"gic-mpic-disabled.dtb"
OLD="/soc/internal-regs/interrupt-controller@20a00"
BASE="https://deb.debian.org/debian/dists/bookworm/main/installer-armhf/current/images/netboot/"
result={"schema":"cre-wrt-mpic-dependency-r08-v1",
        "claim_ceiling":"NON_FLASHABLE_GIC_COMPAT_PLUS_MPIC_DISABLED_DIFFERENTIAL_ONLY",
        "marvell_mpic_emulated":False,"physical_hardware_used":False,
        "target_firmware_executed":False,"verdict":"NOT_RUN"}
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def call(argv):
    p=subprocess.run(argv,text=True,capture_output=True,timeout=25)
    if p.returncode:raise RuntimeError(f"{argv[0]} failure: {p.stderr[-250:]}")
    return p.stdout.strip()
def kernel(name,expected):
    with urlopen(Request(BASE+name,headers={"User-Agent":"CRE-WRT-R08-MPIC/1"}),timeout=60) as resp:
        data=resp.read(32_000_001)
    if len(data)<100_000 or len(data)>32_000_000:
        raise RuntimeError("kernel size outside bound")
    p=ROOT/name
    p.write_bytes(data)
    if sha(p)!=expected:
        raise RuntimeError("mutable upstream kernel changed between paired experiments")
def guest_boot():
    log=ROOT/"mpic-disabled.serial.log"
    argv=["qemu-system-arm","-M","virt","-cpu","cortex-a15","-m","512",
          "-nodefaults","-display","none","-monitor","none","-serial","stdio",
          "-nic","none","-no-reboot","-kernel",str(ROOT/"vmlinuz"),
          "-initrd",str(ROOT/"initrd.gz"),
          "-append","console=ttyAMA0 earlycon=pl011,mmio,0x09000000 loglevel=7",
          "-dtb",str(DISABLED)]
    p=None
    try:
        with log.open("w") as out:
            p=subprocess.Popen(argv,stdout=out,stderr=subprocess.STDOUT)
            until=time.monotonic()+26
            while time.monotonic()<until:
                if p.poll() is not None:break
                d=log.read_text(errors="replace")
                if "Kernel panic" in d or "Run /init as init process" in d:break
                time.sleep(.2)
        d=log.read_text(errors="replace")
        pcs=re.findall(r"PC is at ([^\n\r]+)",d)
        faults=re.findall(r"Unhandled fault: ([^\n\r]+)",d)
        return {"serial_bytes":log.stat().st_size,"sha256":sha(log),
                "linux_banner":"Linux version " in d,"clocksource":"clocksource:" in d,
                "init":"Run /init as init process" in d,"panic":"Kernel panic" in d,
                "gic_fault":any("gic_init_bases" in s for s in pcs),
                "mpic_fault":any("armada_370_xp_mpic_of_init" in s for s in pcs),
                "pc_symbol":pcs[0][:170] if pcs else None,
                "first_fault":faults[0][:160] if faults else None}
    finally:
        if p and p.poll() is None:
            p.terminate()
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=4)
try:
    base=json.loads((ROOT/"gic-probe.json").read_text())
    if base["verdict"]!="PASS_GIC_FIRST_FAULT_CLEARED_ONLY":
        raise RuntimeError("underlying GIC experiment not accepted")
    if base["experiments"][1]["pc_symbol"] is None or "armada_370_xp_mpic_of_init" not in base["experiments"][1]["pc_symbol"]:
        raise RuntimeError("MPIC fault not independently witnessed in paired control")
    if not SHIM.exists():raise RuntimeError("GIC-adapted DTB unavailable")
    result["gic_control_dtb_sha256"]=sha(SHIM)
    shutil.copyfile(SHIM,DISABLED)
    call(["fdtput","-t","s",str(DISABLED),OLD,"status","disabled"])
    if call(["fdtget","-t","s",str(DISABLED),OLD,"status"])!="disabled":
        raise RuntimeError("MPIC disability was not applied to DTB")
    result["disabled_mpic_node"]=OLD
    result["mpic_disabled_dtb_sha256"]=sha(DISABLED)
    for name,identity in base["images"].items():
        kernel(name,identity["sha256"])
    result["qemu_version"]=base["qemu_version"]
    obs=guest_boot()
    result["experiment"]=obs
    if obs["mpic_fault"]:
        result["verdict"]="FAIL_MPIC_FAULT_PERSISTS"
    elif not obs["linux_banner"]:
        result["verdict"]="FAIL_NO_LINUX_INITIALIZATION"
    else:
        result["verdict"]="PASS_MPIC_FIRST_FAULT_CLEARED_ONLY"
        result["next_pc"]=obs["pc_symbol"]
except Exception as exc:
    result["verdict"]="BLOCKED"
    result["error"]={"type":type(exc).__name__,"message":str(exc)[:400]}
finally:
    for name in ("vmlinuz","initrd.gz"):
        (ROOT/name).unlink(missing_ok=True)
    (ROOT/"mpic-probe.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":result["verdict"],
                  "experiment":result.get("experiment"),"error":result.get("error")}))
sys.exit(0 if result["verdict"]=="PASS_MPIC_FIRST_FAULT_CLEARED_ONLY" else 1)
