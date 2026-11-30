#!/usr/bin/env python3
"""Synthetic Tegra X1 GPU GPFIFO -> GMMU -> semaphore DMA memory effect.

All commands and guest memory images are original small fixtures. This tests
a limited GPL Tegra QEMU device implementation, NOT NVIDIA GPU shader ISA,
original firmware, real Jetson graphics, physical timing or trust-chain parity.
"""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys

QEMU=pathlib.Path("replay/tegra-qemu-system-aarch64")
SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
OUT=pathlib.Path("out")
DRAM=0x80000000
RAMFC=DRAM+0x1000
PDB=DRAM+0x3000
PTE=DRAM+0x4000
FIFO=DRAM+0x5000
PB=DRAM+0x6000
TARGET=DRAM+0x7000
GPU=0x57000000
USERD_GET=GPU+0x1000000+34*4
USERD_PUT=GPU+0x1000000+35*4
PAYLOAD=0xBEEFCAFE

def execute():
    argv=[str(QEMU),"-machine","tegrax1","-m","1024",
          "-audio","driver=none","-nodefaults","-display","none",
          "-serial","none","-monitor","none","-d","guest_errors",
          "-D","out/gpu-gpfifo-errors.txt","-S","-qtest","stdio"]
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    events=[]
    def cmd(s):
        if proc.poll() is not None:
            raise RuntimeError("Unexpected QEMU exit "+str(proc.returncode))
        proc.stdin.write(s+"\n")
        proc.stdin.flush()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            if not sel.select(timeout=8):
                raise RuntimeError("QTest no response for "+s)
        raw=proc.stdout.readline().strip()
        events.append({"command":s,"response":raw})
        if not raw.startswith("OK"):
            raise RuntimeError("QTest rejected "+s+" => "+raw)
        m=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",raw)
        return int(m.group(1),16) if m else None
    def write(a,v,verify=False):
        if cmd("writel 0x%08x 0x%08x"%(a,v)) is not None:
            raise RuntimeError("Unexpected write response data")
        if verify and read(a)!=v:
            raise RuntimeError("Guest memory write mismatch at %#x"%a)
    def read(a):
        val=cmd("readl 0x%08x"%a)
        if val is None:raise RuntimeError("Missing read response at %#x"%a)
        return val
    try:
        if read(GPU)!=0x12B000A1:raise RuntimeError("unexpected GPU model identity")
        # Prepare guest RAMFC, a small PDE/PTE table, a one-entry GPFIFO
        # and a PB SetReportSemaphore release command to GPU VA 0x4000.
        word={
            RAMFC+18*4:0x2000, RAMFC+19*4:1<<16,
            RAMFC+128*4:PDB, RAMFC+129*4:0,
            PDB:0, PDB+4:((PTE>>12)<<4)|0x5,
            PTE+2*8:((FIFO>>12)<<4)|1, PTE+2*8+4:0,
            PTE+3*8:((PB>>12)<<4)|1, PTE+3*8+4:0,
            PTE+4*8:((TARGET>>12)<<4)|1, PTE+4*8+4:0,
            FIFO:0x3000, FIFO+4:6<<10,
            PB:0x200406C0, PB+4:0, PB+8:0x4000,
            PB+12:PAYLOAD, PB+16:0, PB+20:0xE0000000,
            TARGET:0
        }
        for addr,val in sorted(word.items()):
            write(addr,val,verify=True)
        if read(TARGET)!=0:raise RuntimeError("target memory not zero")
        # Bind RAMFC to GPU channel zero. A disabled BAR1 gate must prevent
        # command submission, even though USERD register writes are accepted.
        ccsr=0x80000000|(RAMFC>>12)
        write(GPU+0x800000,ccsr)
        write(USERD_PUT,1)
        gate_denied=read(TARGET)
        if gate_denied!=0:
            raise RuntimeError("invalid BAR1 gate executed GPU semaphore")
        write(USERD_PUT,0)
        # Enable BAR1 USERD, push one entry. QEMU must write through GMMU.
        write(GPU+0x2254,0x10000000)
        write(USERD_PUT,1)
        target=read(TARGET)
        get=read(USERD_GET)
        checks={
            "gpu_reset_id":True,
            "guest_ram_setup":True,
            "disabled_bar1_does_not_write":gate_denied==0,
            "enabled_bar1_target_payload":target==PAYLOAD,
            "fifo_get_advanced":get==1
        }
        return {"pass":all(checks.values()),"checks":checks,
                "target_before":0,"target_after_negative":hex(gate_denied),
                "target_after_gpu_submit":hex(target),"expected":hex(PAYLOAD),
                "gpfifo_get":get,"pde_physical":hex(PDB),
                "pte_physical":hex(PTE),"cpu_paused":True,
                "guest_memory_writes":len(word)}
    finally:
        prior=proc.poll()
        if prior is None:proc.terminate()
        try:
            _,err=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _,err=proc.communicate(timeout=5)
        OUT.joinpath("qtest-transcript.json").write_text(json.dumps({
            "argv":argv,"events":events,
            "prior_exit":prior,"final_returncode":proc.returncode,
            "stderr_tail":err[-5000:]},indent=2)+"\n")

def main():
    OUT.mkdir(exist_ok=True)
    digest=hashlib.sha256(QEMU.read_bytes()).hexdigest()
    if digest!=SHA:raise RuntimeError("incorrect pinned public QEMU binary")
    result={"schema":"cre.jfl.synthetic-gpfifo-semaphore/1",
            "source":"yellows8/tegra_qemu",
            "source_commit":"1e835d58bbf9ad818047ceba2257f1dcbda3911b",
            "binary_sha256":digest,
            "no_vendor_firmware":True,"no_gpu_shader_execution":True,
            "physical_fidelity":False,"trial":None,"pass":False}
    try:
        result["trial"]=execute()
        result["pass"]=result["trial"]["pass"]
    except Exception as exc:
        result["error"]=str(exc)
    result["fidelity"]="F2_SYNTHETIC_GPFIFO_GMMU_DMA_EFFECT" if result["pass"] else "F1_MODEL_ONLY_OR_FAILED_GPFIFO"
    OUT.joinpath("verdict.json").write_text(json.dumps(result,indent=2)+"\n")
    log=OUT/"gpu-gpfifo-errors.txt"
    print(json.dumps({"pass":result["pass"],"fidelity":result["fidelity"],
          "trial":result.get("trial"),"error":result.get("error"),
          "guest_errors":log.read_text(errors="replace")[-3200:] if log.exists() else "MISSING"},indent=2))
    if not result["pass"]:sys.exit(1)

if __name__=="__main__":
    main()
