#!/usr/bin/env python3
"""Source-verified *actual QEMU* T210 initial loader boundary, not a Linux boot.

Unlike generic QEMU ARM virt, yellows8 tegrax1 wires machine->bootloader
into internal IRAM but does not call arm_load_kernel. Inspect both paths by
QTest with guest CPUs stopped, preserving independent memory reads.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile
import time

DONOR_REV = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
SOURCE_BLOB = "f31c03fb8a9eadddc16139302bcfd732458a19fd"
QEMU_SHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
BOOT_BASE = 0x40010000
SENTINEL = 0xAA53B001
BOUNDED_SECS = 10

def gitblob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()

def verified_machine_source(src):
    raw=Path(src).read_bytes()
    if gitblob(raw)!=SOURCE_BLOB:
        raise ValueError("unapproved Tegra QEMU source file or changed machine")
    text=raw.decode()
    required=("static void load_memory_images(MachineState *machine)",
              "machine->bootloader != NULL", "load_image_targphys(machine->bootloader",
              "BOOTLOADER_BASE 0x40010000", "load_memory_images(machine);")
    if any(v not in text for v in required):
        raise ValueError("missing expected source loader anchors")
    if "arm_load_kernel(" in text or "machine->kernel_filename" in text:
        raise ValueError("upstream machine acquired Linux loader; re-audit required")
    return hashlib.sha256(raw).hexdigest()

def start_qtest(binary, test_mode, payload, output):
    modeflag={"bootloader":"-bootloader","kernel":"-kernel"}[test_mode]
    argv=[str(binary),"-M","tegrax1","-m","1024","-audio","driver=none",
          "-nodefaults","-display","none","-serial","none","-monitor","none",
          "-S","-qtest","stdio",modeflag,str(payload)]
    child=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,bufsize=0,start_new_session=True)
    records=[]
    stderr=bytearray()
    reply=None
    started=time.monotonic()
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout,selectors.EVENT_READ,"stdout")
        selector.register(child.stderr,selectors.EVENT_READ,"stderr")
        try:
            deadline=started+BOUNDED_SECS
            while time.monotonic()<deadline and reply is None:
                ready=selector.select(timeout=0.1)
                for key,_ in ready:
                    if key.data=="stderr":
                        x=os.read(key.fileobj.fileno(),4096)
                        if x:
                            stderr.extend(x[:max(0,32000-len(stderr))])
                        else:
                            selector.unregister(key.fileobj)
                if child.poll() is not None:
                    break
                if time.monotonic()-started>.4:
                    cmd=f"readl 0x{BOOT_BASE:08x}\n".encode()
                    try:
                        child.stdin.write(cmd)
                        child.stdin.flush()
                    except BrokenPipeError:
                        break
                    records.append({"request":cmd.decode().strip()})
                    response_deadline=time.monotonic()+5
                    while reply is None and time.monotonic()<response_deadline:
                        if child.poll() is not None:
                            break
                        ready=selector.select(timeout=0.25)
                        for key,_ in ready:
                            buf=os.read(key.fileobj.fileno(),4096 if key.data=="stderr" else 200)
                            if not buf:
                                selector.unregister(key.fileobj)
                                continue
                            if key.data=="stdout":
                                reply=buf.decode(errors="replace").strip()
                                records[-1]["reply"]=reply
                            else:
                                stderr.extend(buf[:max(0,32000-len(stderr))])
                    break
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
            for s in (child.stdin,child.stdout,child.stderr):
                try:s.close()
                except OSError:pass
    (output/f"{test_mode}-stderr.txt").write_text(stderr.decode(errors="replace")[-20000:])
    (output/f"{test_mode}-qtest.json").write_text(json.dumps(records,indent=2)+"\n")
    found=re.fullmatch(r"OK 0x([0-9a-fA-F]{1,16})",reply or "")
    val=int(found.group(1),16) if found else None
    return {"mode":test_mode,"requested_cli_flag":modeflag,"qtest_read_address":f"0x{BOOT_BASE:08x}",
            "observed_u32":val,"observed_sentinel":val==SENTINEL,
            "process_exit":child.returncode,"qtest_answer":reply,
            "evidence_present":bool(reply or stderr),
            "source_device":"REAL_QEMU_TEGRAX1_STOPPED_CPU",
            "linux_guest_booted":False,"nvgpu_driver_initialized":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--machine-source",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    digest=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    if digest!=QEMU_SHA:raise ValueError("QEMU executable not hash qualified")
    source_hash=verified_machine_source(a.machine_source)
    a.out.mkdir(parents=True,exist_ok=False)
    payload=a.out/"arm-bootloader-unique.bin"
    payload.write_bytes(SENTINEL.to_bytes(4,"little")+b"\x55\xaa\x11\x22"*3)
    results=[start_qtest(a.binary,mode,payload,a.out) for mode in ("bootloader","kernel")]
    evidence={
       "schema":"cre.gpu.r06.tegra-boot-handoff/1","source_repo":"yellows8/tegra_qemu",
       "source_revision":DONOR_REV,"machine_source_git_blob":SOURCE_BLOB,
       "machine_source_sha256":source_hash,"qemu_binary_sha256":digest,
       "bootloader_expected_address":f"0x{BOOT_BASE:08x}",
       "sentinel":f"0x{SENTINEL:08x}","real_qemu_process_executed":True,
       "operating_system_or_original_nvgpu_executed":False,
       "firmware_chain_qualified":False,"results":results
    }
    (a.out/"tegra-loader-contract.json").write_text(json.dumps(evidence,indent=2)+"\n")
    for x in results:print(f"TEGRA_LOADER mode={x['mode']} val={x['observed_u32']} exit={x['process_exit']}")
    if not results[0]["observed_sentinel"]:
        raise RuntimeError("actual QEMU bootloader did not expose loaded IRAM sentinel")
    if results[1]["observed_sentinel"]:
        raise RuntimeError("kernel option unexpectedly loaded same IRAM sentinel; re-audit")
    print("TEGRA_SOURCE_BOOTLOADER_CONTRACT_PASS; actual Linux/driver NOT RUN")

if __name__=="__main__":
    main()
