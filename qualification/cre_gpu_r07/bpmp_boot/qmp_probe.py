#!/usr/bin/env python3
"""Actually execute an original ARMv7 IRAM bootloader in GPL Tegra QEMU.

No true Nano firmware, ARM64 Linux guest or nvgpu driver is asserted. An
independent QMP HMP 'xp' host readback must witness the BPMP code's RAM store.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

DONOR_REV = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
QEMU_SHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
SENTINEL = 0xBA5E0F00
TARGET_PA = 0x8000A200
OBS_SECS = 4

def qmp_command(stream, value):
    line=json.dumps(value,separators=(",",":")).encode()+b"\n"
    stream.write(line);stream.flush()
    while True:
        response=stream.readline()
        if not response:
            raise RuntimeError("QMP EOF before reply")
        parsed=json.loads(response)
        if "return" in parsed:
            return parsed["return"]
        if "error" in parsed:
            raise RuntimeError(f"QMP refused {value.get('execute')}: {parsed['error']}")
        # Ignore async QMP events but never manufacture a command reply.

def inspect(binary, image, mode, evidence):
    qmp_path=evidence/f"{mode}.sock"
    if qmp_path.exists():qmp_path.unlink()
    argv=[str(binary),"-M","tegrax1","-m","1024","-audio","driver=none",
          "-nodefaults","-display","none","-serial","none","-monitor","none",
          "-qmp",f"unix:{qmp_path},server=on,wait=off"]
    if mode=="bootloader":
        argv.extend(("-bootloader",str(image)))
    stderr=evidence/f"{mode}-stderr.txt"
    with stderr.open("wb") as errors:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                               stderr=errors,start_new_session=True)
        snapshots=[]
        try:
            deadline=time.monotonic()+8
            while not qmp_path.exists() and child.poll() is None and time.monotonic()<deadline:
                time.sleep(0.06)
            if not qmp_path.exists():
                raise RuntimeError(f"QMP socket absent: {mode}, QEMU exit {child.poll()}")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(qmp_path))
                stream=conn.makefile("rwb",buffering=0)
                greeting=json.loads(stream.readline())
                if "QMP" not in greeting:
                    raise RuntimeError("missing QMP handshake")
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for seconds in (.3,1.0,2.0):
                    time.sleep(seconds if not snapshots else max(.1,seconds-snapshots[-1]["elapsed_s"]))
                    result=qmp_command(stream,{"execute":"human-monitor-command",
                                              "arguments":{"command-line":f"xp /1wx 0x{TARGET_PA:x}"}})
                    if not isinstance(result,str):
                        raise RuntimeError(f"unexpected HMP memory reply: {result!r}")
                    words=re.findall(r"0x([0-9a-fA-F]{1,8})\b",result)
                    observed=int(words[-1],16) if words else None
                    snapshots.append({"elapsed_s":seconds,
                                      "hmp_excerpt":result[:300],
                                      "memory_word":observed})
                status=qmp_command(stream,{"execute":"query-status"})
                cpus=qmp_command(stream,{"execute":"query-cpus-fast"})
                stream.close()
        finally:
            if child.poll() is None:
                child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
    if qmp_path.exists():qmp_path.unlink()
    return {"mode":mode,"argv":argv,"snapshots":snapshots,
            "qmp_cpu_count":len(cpus) if isinstance(cpus,list) else None,
            "qmp_status":status,"qemu_exit_after_bounded_shutdown":child.returncode,
            "sentinel_observed":any(x["memory_word"]==SENTINEL for x in snapshots),
            "linux_guest_booted":False,"nvgpu_driver_initialized":False,
            "physical_jetson_hil":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--bootloader",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    digest=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    if digest!=QEMU_SHA:
        raise RuntimeError("unapproved QEMU binary")
    boot=a.bootloader.read_bytes()
    if not 8<=len(boot)<=4096:
        raise RuntimeError("empty or over-budget ARMv7 boot image")
    a.out.mkdir(parents=True,exist_ok=False)
    results=[]
    for mode in ("bootloader","absent"):
        try:
            results.append(inspect(a.binary,a.bootloader,mode,a.out))
        except Exception as error:
            (a.out/f"{mode}-first-failure.txt").write_text(f"{type(error).__name__}: {error}\n")
            raise
    receipt={
      "schema":"cre.gpu.r07.bpmp-original-a32-execution/1",
      "qemu_source_revision":DONOR_REV,"qemu_binary_sha256":digest,
      "original_bootloader_source":"qualification/cre_gpu_r07/bpmp_boot/bootrom_writer.S",
      "bootloader_binary_sha256":hashlib.sha256(boot).hexdigest(),
      "payload_armv7_iram":True,"observed_physical_address":f"0x{TARGET_PA:08x}",
      "expected_word":f"0x{SENTINEL:08x}","real_emulated_cpu_execution_qualified":False,
      "nvgpu_driver_initialized":False,"actual_linux":False,
      "physical_hil":False,"results":results
    }
    receipt["real_emulated_cpu_execution_qualified"]=(
        results[0]["sentinel_observed"] and not results[1]["sentinel_observed"]
    )
    (a.out/"bpmp-execution.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    for x in results:
        print("TEGRA_R07_CPU",x["mode"],x["sentinel_observed"],x["snapshots"])
    if not receipt["real_emulated_cpu_execution_qualified"]:
        raise RuntimeError("BPMP bootloader external QMP store and negative did not qualify")
    print("INDEPENDENT_BPMP_GUEST_ARMV7_EXECUTION_PASS; nvgpu and Linux NOT RUN")

if __name__=="__main__":
    main()
