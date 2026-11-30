#!/usr/bin/env python3
"""Differential ARM boot probe: generic virt DTB vs real Rango DTB on same QEMU.
A silent target is UNKNOWN, not proof of a particular missing register/device.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import Request, urlopen

ROOT=Path(os.getenv("CRE_BOOT_WORK","/tmp/cre-wrt-r08-boot"))
ROOT.mkdir(parents=True,exist_ok=True)
TARGET=ROOT/"target"/"board.dtb"
BASE="https://deb.debian.org/debian/dists/bookworm/main/installer-armhf/current/images/netboot"
report={"schema":"cre-wrt-arm-dtb-differential-r08-v1",
        "claim_ceiling":"QEMU_VIRT_WITH_TARGET_DTB_DIFFERENTIAL_NOT_ARMADA_EMULATION",
        "target_firmware_executed":False, "qemu_armada_machine":False,
        "native_cre_runtime_connected":False,
        "experiments":[],"verdict":"NOT_RUN"}
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def fetch(name):
    url=BASE+"/"+name
    req=Request(url,headers={"User-Agent":"CRE-WRT-public-boot-differential"})
    with urlopen(req,timeout=70) as stream:
        payload=stream.read(32_000_001)
    if len(payload)<100_000 or len(payload)>32_000_000:
        raise RuntimeError("image size out of bounds "+name)
    dest=ROOT/name
    dest.write_bytes(payload)
    return {"url":url,"sha256":sha(dest),"size":len(payload),
            "immutable_url":False}
def boot(label, dtb=None):
    cmd=["qemu-system-arm","-M","virt","-cpu","cortex-a15","-m","512",
         "-nodefaults","-display","none","-monitor","none","-serial","stdio",
         "-nic","none","-no-reboot",
         "-kernel",str(ROOT/"vmlinuz"),"-initrd",str(ROOT/"initrd.gz"),
         "-append","console=ttyAMA0 earlycon=pl011,mmio,0x09000000 loglevel=7"]
    if dtb:
        cmd += ["-dtb",str(dtb)]
    outfile=ROOT/(label+"-serial.log")
    p=None
    try:
        with outfile.open("w") as file:
            p=subprocess.Popen(cmd,stdout=file,stderr=subprocess.STDOUT)
            deadline=time.monotonic()+(24 if dtb else 28)
            while time.monotonic()<deadline:
                if p.poll() is not None: break
                if not dtb and "Run /init as init process" in outfile.read_text(errors="replace"):
                    break
                time.sleep(0.25)
        output=outfile.read_text(errors="replace")
        seen={
            "linux_banner": bool(re.search(r"Linux version \d",output)),
            "gic":bool(re.search(r"GIC|interrupt controller",output,re.I)),
            "clocksource":bool(re.search(r"clocksource|arch_timer",output,re.I)),
            "init": "Run /init as init process" in output,
            "panic":bool(re.search(r"Kernel panic",output,re.I))
        }
        experiment={"id":label,"dtb":"RANGO_REAL_DTB" if dtb else "QEMU_GENERATED_VIRT",
            "signals":seen,"serial_bytes":outfile.stat().st_size,
            "serial_sha256":sha(outfile),"qemu_exit_before_kill":p.poll(),
            "note":"Silence under target DTB does not identify a missing MMIO register."}
        report["experiments"].append(experiment)
        return experiment
    finally:
        if p is not None and p.poll() is None:
            p.terminate()
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill();p.wait(timeout=4)

try:
    if not TARGET.exists():
        raise RuntimeError("missing compiled Rango DTB")
    report["target_dtb_sha256"]=sha(TARGET)
    report["images"]={name:fetch(name) for name in ("vmlinuz","initrd.gz")}
    report["qemu_version"]=subprocess.check_output(
        ["qemu-system-arm","--version"],text=True,timeout=10).splitlines()[0]
    control=boot("virt-control")
    target=boot("rango-dtb-probe",TARGET)
    if not (control["signals"]["linux_banner"] and control["signals"]["gic"]
            and control["signals"]["clocksource"] and control["signals"]["init"]):
        raise RuntimeError("control failed to boot Linux/GIC/timer/init")
    report["target_observation"]=(
        "TARGET_GUEST_INIT_OBSERVED_UNEXPECTED" if target["signals"]["init"]
        else "TARGET_EARLY_BOOT_OBSERVED" if target["signals"]["linux_banner"]
        else "NO_TARGET_BOOT_EVIDENCE_UNDER_VIRT")
    report["verdict"]="PASS_CONTROLLED_BOOT_DIFFERENTIAL_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:650]}
finally:
    for name in ("vmlinuz","initrd.gz"):
        (ROOT/name).unlink(missing_ok=True)
    (ROOT/"differential.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"target":report.get("target_observation"),
                  "experiments":[x["signals"] for x in report["experiments"]],
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_CONTROLLED_BOOT_DIFFERENTIAL_ONLY" else 1)
