#!/usr/bin/env python3
"""Actually execute an original ARM64 stub on native Tegra X1 Cortex-A57 CPU0.

This is an EXPLICIT *diagnostic* QEMU generic-loader bypass of the original
T210 BPMP/secure boot chain; its outcome never asserts NVIDIA firmware parity.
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
MACHINE_SOURCE_BLOB="f31c03fb8a9eadddc16139302bcfd732458a19fd"
GENERIC_LOADER_BLOB="ea8628b89269b4a2599c4bf7a90cbb99de6c0d9b"
LOAD_PA=0x80010000
OUTPUT_PA=0x8000A204
MARKER=0xC0FE0123

def gitblob(content):
    return hashlib.sha1(f"blob {len(content)}\0".encode()+content).hexdigest()

def validate_source(source,machine):
    loader=Path(source).read_bytes()
    m=Path(machine).read_bytes()
    if gitblob(loader)!=GENERIC_LOADER_BLOB or gitblob(m)!=MACHINE_SOURCE_BLOB:
        raise ValueError("unapproved QEMU machine/loader source")
    if b'DEFINE_PROP_UINT32("cpu-num"' not in loader:
        raise ValueError("loader cannot admit explicit CPU index")
    if b'cc->set_pc(s->cpu, s->addr)' not in loader:
        raise ValueError("loader PC semantics absent")
    if b'"cortex-a57"' not in m or b"start-powered-off" not in m:
        raise ValueError("unverified A57 machine/boot behavior")
    if b'TEGRA_CCPLEX_CORE0' not in m:
        raise ValueError("CPU0 reset path not pinned")
    return hashlib.sha256(loader).hexdigest()

def execute(binary,stub,label,out):
    direct=label=="cpu0"
    option=f"loader,file={stub},addr=0x{LOAD_PA:x},force-raw=on"
    if direct:
        option+=",cpu-num=0"
    socket_path=out/f"{label}.sock"
    if socket_path.exists():socket_path.unlink()
    argv=[str(binary),"-M","tegrax1","-m","1024","-audio","driver=none",
          "-nodefaults","-display","none","-serial","none","-monitor","none",
          "-device",option]
    if label=="reset_vector":
        # The real modeled Tegra SB controller exposes the AArch64 vector at
        # SB_BASE 0x6000c200 + AA64_RESET_LOW 0x30. Bit0 is the selector.
        # This source-bound diagnostic writes the register at machine reset;
        # it does NOT replace NVIDIA secure-boot firmware.
        argv.extend(("-device","loader,addr=0x6000c230,data=0x80010001,data-len=4"))
    argv.extend(("-qmp",f"unix:{socket_path},server=on,wait=off"))
    stderr=out/f"{label}-stderr.txt"
    samples=[]
    with stderr.open("wb") as errorlog:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                               stderr=errorlog,start_new_session=True)
        try:
            until=time.monotonic()+7
            while not socket_path.exists() and child.poll() is None and time.monotonic()<until:
                time.sleep(.06)
            if not socket_path.exists():
                raise RuntimeError(f"No QMP socket from loader mode {label}: exit={child.poll()}")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(socket_path))
                stream=conn.makefile("rwb",buffering=0)
                greet=json.loads(stream.readline())
                if "QMP" not in greet:
                    raise RuntimeError("invalid QMP greeting")
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for delta in (.3,.7,1.0):
                    time.sleep(delta)
                    read=qmp_command(stream,{"execute":"human-monitor-command",
                       "arguments":{"command-line":f"xp /1wx 0x{OUTPUT_PA:x}"}})
                    words=re.findall(r"0x([0-9a-fA-F]{1,8})\b",read)
                    observed=int(words[-1],16) if words else None
                    cpus=qmp_command(stream,{"execute":"query-cpus-fast"})
                    # Capture the generic loader's actual bytes and CPU state,
                    # distinguishing a missing load from a powered-off CPU.
                    loaded=qmp_command(stream,{"execute":"human-monitor-command",
                       "arguments":{"command-line":f"xp /4wx 0x{LOAD_PA:x}"}})
                    reset_low=qmp_command(stream,{"execute":"human-monitor-command",
                       "arguments":{"command-line":"xp /1wx 0x6000c230"}})
                    rvwords=re.findall(r"0x([0-9a-fA-F]{1,8})\b",reset_low)
                    vector=int(rvwords[-1],16) if rvwords else None
                    regs=qmp_command(stream,{"execute":"human-monitor-command",
                       "arguments":{"command-line":"info registers"}})
                    cpu_list=qmp_command(stream,{"execute":"human-monitor-command",
                       "arguments":{"command-line":"info cpus"}})
                    # QMP CPU identity is source-owned. HMP registration is a
                    # diagnostic vantage, never an authenticated execution.
                    zero=[c for c in cpus if c.get("cpu-index")==0]
                    samples.append({"memory_value":observed,"host_readback":read[:240],
                                    "loader_ram_bytes":loaded[:700],
                                    "reset_vector_low":vector,
                                    "reset_register_raw":reset_low[:240],
                                    "cpu0_registers":regs[:2500],
                                    "all_cpu_register_status":cpu_list[:1800],
                                    "cpu0":zero[:1]})
                status=qmp_command(stream,{"execute":"query-status"})
                stream.close()
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
    if socket_path.exists():socket_path.unlink()
    return {
       "mode":label,"argv":argv,"observations":samples,
       "source_diagnostic_loader":True,
       "memory_effect_seen":any(x["memory_value"]==MARKER for x in samples),
       "qemu_status":status,"exit_after_bounded_shutdown":child.returncode,
       "physical_hardware":False,"original_nvidia_boot_firmware":False,
       "unmodified_nvgpu_driver_executed":False,"linux_kernel_booted":False
    }

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--stub",required=True,type=Path)
    parser.add_argument("--loader-source",required=True,type=Path)
    parser.add_argument("--machine-source",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    digest=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    if digest!=QEMU_SHA:
        raise ValueError("QEMU executable bytes mismatch")
    source_hash=validate_source(a.loader_source,a.machine_source)
    image=a.stub.read_bytes()
    if len(image)<8 or len(image)>4096:
        raise ValueError("invalid bounded A64 executable")
    a.out.mkdir(parents=True,exist_ok=False)
    results=[]
    for mode in ("reset_vector","cpu0","no_cpu_num"):
        try:
            results.append(execute(a.binary,a.stub,mode,a.out))
        except Exception as e:
            (a.out/f"{mode}-failure.txt").write_text(f"{type(e).__name__}: {e}\n")
            raise
    positive,cpu_direct,negative=results
    outcome=(positive["memory_effect_seen"] and not cpu_direct["memory_effect_seen"]
             and not negative["memory_effect_seen"])
    record={"schema":"cre.gpu.r08.a57-diagnostic-execution/1",
            "source_generic_loader_blob":GENERIC_LOADER_BLOB,
            "source_machine_blob":MACHINE_SOURCE_BLOB,
            "generic_loader_sha256":source_hash,"qemu_binary_sha256":digest,
            "guest_stub_sha256":hashlib.sha256(image).hexdigest(),
            "a57_executed_own_instruction_witness":outcome,
            "not_a_real_boot_chain":True,"not_original_l4t_kernel":True,
            "not_nvgpu_driver":True,"output_address":f"0x{OUTPUT_PA:x}",
            "expected_marker":f"0x{MARKER:x}","results":results}
    (a.out/"a57-execution.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    for x in results:
        print("A57_DIAGNOSTIC",x["mode"],x["memory_effect_seen"],
              [o["memory_value"] for o in x["observations"]])
    if not outcome:
        raise RuntimeError("A57 source-specific CPU0 diagnostic test did not qualify")
    print("INDEPENDENT_A57_NATIVE_QEMU_DIAGNOSTIC_EXECUTION_PASS; secure chain NOT qualified")

if __name__=="__main__":
    main()
