#!/usr/bin/env python3
"""Original A57 EL3 -> nonsecure EL2h ERET execution and CurrentEL memory oracle.
Actual BPMP PMC/CAR release is reused from R10; no OEM NVIDIA boot claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"cre_gpu_r07"/"bpmp_boot"))
from qmp_probe import qmp_command

QEMU_SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
SB=0x6000c230
PMC_TOGGLE=0x7000e430
PMC_STATUS=0x7000e438
CAR_RESET=0x60006454
BPMP_RAM=0x8000a200
A57_RAM=0x8000a204
EL2_RAM=0x8000a208
ENTRY=0x80010000
BPMP_VALUE=0xba5e0f00
A57_VALUE=0xc0fe0123
SB_VALUE=0x80010001
MODES=("complete","omit_pmc","omit_car","omit_eret","absent")

def phys(stream,addr):
    raw=qmp_command(stream,{"execute":"human-monitor-command",
            "arguments":{"command-line":f"xp /1wx 0x{addr:x}"}})
    words=re.findall(r"0x([0-9a-fA-F]{1,8})\b",raw)
    return (int(words[-1],16) if words else None, raw[:200])

def collect(binary, bpmp, arm64, mode, evidence):
    sock=evidence/f"{mode}.sock"
    if sock.exists():sock.unlink()
    argv=[str(binary),"-M","tegrax1","-m","1024","-audio","driver=none",
          "-nodefaults","-display","none","-serial","none","-monitor","none",
          "-device",f"loader,file={arm64},addr=0x{ENTRY:x},force-raw=on",
          "-qmp",f"unix:{sock},server=on,wait=off"]
    if mode!="absent":
        argv.extend(("-bootloader",str(bpmp)))
    stderr=evidence/f"{mode}-stderr.txt"
    samples=[]
    with stderr.open("wb") as error_file:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                               stderr=error_file,start_new_session=True)
        try:
            until=time.monotonic()+7
            while not sock.exists() and child.poll() is None and time.monotonic()<until:
                time.sleep(.06)
            if not sock.exists():
                raise RuntimeError(f"No QMP socket from {mode}; QEMU status={child.poll()}")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(sock))
                stream=conn.makefile("rwb",buffering=0)
                greet=json.loads(stream.readline())
                if "QMP" not in greet:
                    raise RuntimeError("no original QMP greeting")
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for seconds in (.3,.7,1.0):
                    time.sleep(seconds)
                    mem={}
                    for key,addr in (("bpmp",BPMP_RAM),("a57",A57_RAM),("current_el",EL2_RAM),
                                     ("sb",SB),("pmc_status",PMC_STATUS),
                                     ("car_reset",CAR_RESET),("a57_code",ENTRY)):
                        value,raw=phys(stream,addr)
                        mem[key]={"word":value,"raw":raw}
                    cpus=qmp_command(stream,{"execute":"query-cpus-fast"})
                    cpu0=[x for x in cpus if x.get("cpu-index")==0]
                    samples.append({"elapsed_sample":seconds,"memory":mem,
                                    "cpu0":cpu0[:1],"cpu_count":len(cpus)})
                status=qmp_command(stream,{"execute":"query-status"})
                stream.close()
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
    if sock.exists():sock.unlink()
    return {
        "mode":mode,"observations":samples,"qmp_status":status,
        "process_exit_after_shutdown":child.returncode,
        "bpmp_executed":any(x["memory"]["bpmp"]["word"]==BPMP_VALUE for x in samples),
        "a57_executed":any(x["memory"]["a57"]["word"]==A57_VALUE for x in samples),
        "el2_recorded":any(x["memory"]["current_el"]["word"]==0x8 for x in samples),
        "security_vector_staged":any(x["memory"]["sb"]["word"]==SB_VALUE for x in samples),
        "actual_nvidia_firmware":False,"linux_kernel_booted":False,"nvgpu_driver_initialized":False
    }

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--a57",required=True,type=Path)
    parser.add_argument("--a57-no-eret",required=True,type=Path)
    parser.add_argument("--bpmp-complete",required=True,type=Path)
    parser.add_argument("--bpmp-omit-pmc",required=True,type=Path)
    parser.add_argument("--bpmp-omit-car",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    digest=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    if digest!=QEMU_SHA:raise ValueError("unapproved Tegra QEMU bytes")
    images={"complete":a.bpmp_complete,"omit_pmc":a.bpmp_omit_pmc,"omit_car":a.bpmp_omit_car,"omit_eret":a.bpmp_complete}
    for path in [a.a57,a.a57_no_eret,*images.values()]:
        if not 8<=len(path.read_bytes())<=4096:raise ValueError("invalid bounded original diagnostic binary")
    a.out.mkdir(parents=True,exist_ok=False)
    results=[]
    for mode in MODES:
        try:
            results.append(collect(a.binary,images.get(mode),a.a57_no_eret if mode=="omit_eret" else a.a57,mode,a.out))
        except Exception as e:
            (a.out/f"{mode}-first-failure.txt").write_text(f"{type(e).__name__}: {e}\n")
            raise
    d={x["mode"]:x for x in results}
    enough=(d["complete"]["a57_executed"] and d["complete"]["el2_recorded"] and
            d["complete"]["bpmp_executed"] and d["complete"]["security_vector_staged"] and
            all(not d[z]["a57_executed"] and not d[z]["el2_recorded"] for z in ("omit_pmc","omit_car","omit_eret","absent")))
    receipt={
      "schema":"cre.gpu.r11.a57-eret-el2/1",
      "source":"source-qualified GPL Tegra QEMU T210",
      "qemu_binary_sha256":digest,
      "a57_image_sha256":hashlib.sha256(a.a57.read_bytes()).hexdigest(),
      "negative_no_eret_sha256":hashlib.sha256(a.a57_no_eret.read_bytes()).hexdigest(),
      "bpmp_image_sha256":{k:hashlib.sha256(v.read_bytes()).hexdigest() for k,v in images.items()},
      "qualified_el3_to_nonsecure_el2h_eret":enough,
      "currentel_observed_value":0x8,
      "a57_reset_power_sequence_reused_from_r10":True,
      "actual_secure_boot_chain":False,"original_linux_boot":False,"original_nvgpu_driver_init":False,
      "host_gpu_acceleration":False,"actual_CRE_admission":False,"physical_jetson":False,
      "results":results
    }
    (a.out/"a57-handoff.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    for x in results:
        print("A57_ERET",x["mode"],"bpmp",x["bpmp_executed"],
              "rvbar",x["security_vector_staged"],"a57",x["a57_executed"],"el2",x["el2_recorded"],
              "observed",[(z["memory"]["a57"]["word"],z["memory"]["pmc_status"]["word"],
                           z["memory"]["car_reset"]["word"]) for z in x["observations"]])
    if not enough:
        raise RuntimeError("A57 EL3-to-EL2 exception return or omission controls did not qualify")
    print("INDEPENDENT_NATIVE_TEGRA_A57_EL2_ERET_PASS; Linux boot and NVIDIA firmware NOT qualified")

if __name__=="__main__":
    main()
