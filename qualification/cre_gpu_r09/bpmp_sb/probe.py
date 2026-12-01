#!/usr/bin/env python3
"""Actual BPMP ARM32 guest writes Tegra Security Boot AArch64 vector through MMIO.

Read back by external QMP, not guest-provided logs. This is a staged vector
only, NOT A57 release, Linux startup, original firmware or nvgpu driver.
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
SB_REG=0x6000C230
RAM_ADDR=0x8000A200
SB_VECTOR=0x80010001
RAM_SENTINEL=0xBA5E0F00

def read_phys(stream,addr):
    raw=qmp_command(stream,{"execute":"human-monitor-command",
            "arguments":{"command-line":f"xp /1wx 0x{addr:x}"}})
    words=re.findall(r"0x([0-9a-fA-F]{1,8})\b",raw)
    return (int(words[-1],16) if words else None,raw[:200])

def observe(binary,raw_image,mode,out):
    sock=out/f"{mode}.sock"
    if sock.exists():sock.unlink()
    argv=[str(binary),"-M","tegrax1","-m","1024","-audio","driver=none",
          "-nodefaults","-display","none","-serial","none","-monitor","none",
          "-qmp",f"unix:{sock},server=on,wait=off"]
    if mode=="bpmp":
        argv.extend(("-bootloader",str(raw_image)))
    err=out/f"{mode}-stderr.txt"
    samples=[]
    with err.open("wb") as errorlog:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                               stderr=errorlog,start_new_session=True)
        try:
            until=time.monotonic()+7
            while not sock.exists() and child.poll() is None and time.monotonic()<until:
                time.sleep(.06)
            if not sock.exists():
                raise RuntimeError(f"No native QMP connection in {mode}: exit={child.poll()}")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(sock))
                stream=conn.makefile("rwb",buffering=0)
                greet=json.loads(stream.readline())
                if "QMP" not in greet:raise RuntimeError("no native QMP greeting")
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for t in (.3,.7,1):
                    time.sleep(t)
                    ram,ram_raw=read_phys(stream,RAM_ADDR)
                    sb,sb_raw=read_phys(stream,SB_REG)
                    cpus=qmp_command(stream,{"execute":"query-cpus-fast"})
                    samples.append({"ram":ram,"security_reset_vector":sb,
                                    "ram_qmp":ram_raw,"security_qmp":sb_raw,
                                    "cpu_count":len(cpus)})
                status=qmp_command(stream,{"execute":"query-status"})
                stream.close()
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
    if sock.exists():sock.unlink()
    return {"label":mode,"observations":samples,"qmp_status":status,
            "qemu_exit_after_bounded_shutdown":child.returncode,
            "ram_witness":any(x["ram"]==RAM_SENTINEL for x in samples),
            "sb_vector_witness":any(x["security_reset_vector"]==SB_VECTOR for x in samples),
            "actual_a57_release":False,"original_nvidia_firmware":False,"linux_driver":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--bootloader",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    digest=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    if digest!=QEMU_SHA:raise ValueError("unapproved native GPL QEMU executable")
    raw=a.bootloader.read_bytes()
    if not 8<=len(raw)<=4096:raise ValueError("empty or over-budget BPMP code")
    a.out.mkdir(parents=True,exist_ok=False)
    results=[]
    for mode in ("bpmp","absent"):
        try:results.append(observe(a.binary,a.bootloader,mode,a.out))
        except Exception as e:
            (a.out/f"{mode}-failure.txt").write_text(f"{type(e).__name__}: {e}\n")
            raise
    present,negative=results
    qualified=(present["ram_witness"] and present["sb_vector_witness"]
               and not negative["ram_witness"] and not negative["sb_vector_witness"])
    verdict={"schema":"cre.gpu.r09.bpmp-aa64-resetvector/1",
             "source_loader":"yellows8/tegra_qemu@1e835d58bbf9ad818047ceba2257f1dcbda3911b",
             "source_a32":"qualification/cre_gpu_r09/bpmp_sb/bootrom_reset.S",
             "actual_binary_sha256":digest,"a32_payload_sha256":hashlib.sha256(raw).hexdigest(),
             "mmio_base":"0x6000c200","aa64_reset_low_offset":"0x30",
             "reset_bit_selects_secure_boot_vector":True,
             "external_qmp_ram_and_sb_witness":qualified,
             "a57_released":False,"original_kernel_booted":False,
             "original_firmware_reconstructed":False,
             "nvgpu_driver_initialized":False,"results":results}
    (a.out/"bpmp-sb-reset-vector.json").write_text(json.dumps(verdict,sort_keys=True,indent=2)+"\n")
    for x in results:
        print("BPMP_SB",x["label"],x["ram_witness"],x["sb_vector_witness"],x["observations"])
    if not qualified:raise RuntimeError("original ARM BPMP SB reset-vector MMIO effect not qualified")
    print("INDEPENDENT_NATIVE_BPMP_SB_VECTOR_PASS; A57 not released")

if __name__=="__main__":
    main()
