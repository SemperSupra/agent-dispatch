#!/usr/bin/env python3
"""Tegra X1 QEMU synthetic GPFIFO -> Host1x syncpoint end-to-end experiment.

This verifies a *donor model*'s limited GPFIFO, GMMU and host1x interaction.
It does not implement shaders, emulate NVIDIA firmware, or prove physical parity.
All guest commands and memory contents here are independently authored.
"""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys

OUT=pathlib.Path("out")
QEMU=pathlib.Path("replay/tegra-qemu-system-aarch64")
SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"

DRAM=0x80000000
INSTANCE=DRAM+0x1000
GPFIFO_PHYS=DRAM+0x5000
PDB_PHYS=DRAM+0x3000
PT_PHYS=DRAM+0x4000
PUSH_PHYS=DRAM+0x6000
GPFIFO_GVA=0x2000
PUSH_GVA=0x3000
GPU=0x57000000
CCSR=GPU+0x00800000
BAR1_BASE_REGISTER=GPU+0x2254
USERD_GP_PUT=GPU+0x01000000+35*4
USERD_GP_GET=GPU+0x01000000+34*4
SYNCPOINT=0x50000000+0x2100+0xF80+4  # X1 channel sync aperture 0x2100 + syncpt reg 0xf80, syncpoint index 1

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def trial():
    command=[str(QEMU),"-machine","tegrax1","-m","1024",
             "-audio","driver=none","-nodefaults","-display","none",
             "-serial","none","-monitor","none","-d","guest_errors",
             "-D","out/gpu-guest-errors.log","-S","-qtest","stdio"]
    proc=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    events=[]
    error=None
    result={}
    def send(s):
        if proc.poll() is not None:
            raise RuntimeError("QEMU ended before command: "+str(proc.returncode))
        proc.stdin.write(s+"\n")
        proc.stdin.flush()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            if not sel.select(timeout=8):
                raise RuntimeError("QTest timeout: "+s)
        raw=proc.stdout.readline()
        events.append({"command":s,"response":raw.strip()})
        if not raw.startswith("OK"):
            raise RuntimeError("QTest refused command "+s+" with "+repr(raw))
        number=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",raw.strip())
        return int(number.group(1),16) if number else None
    def rd(addr):
        v=send("readl 0x%08x"%addr)
        if v is None:raise RuntimeError("No QTest read value: %#x"%addr)
        return v
    def wr(addr,word,verify=False):
        v=send("writel 0x%08x 0x%08x"%(addr,word))
        if v is not None:raise RuntimeError("Unexpected write data returned")
        if verify and rd(addr)!=word:
            raise RuntimeError("Guest RAM write verification failed at %#x"%addr)
    try:
        if rd(GPU)!=0x12B000A1:
            raise RuntimeError("Wrong Tegra X1 GPU identity")
        initial=rd(SYNCPOINT)
        if initial!=0:
            raise RuntimeError("Host1x syncpoint not reset to zero: %#x"%initial)

        # Guest channel context: RAMFC GP FIFO base, queue depth=2, page-directory base.
        wr(INSTANCE+18*4,GPFIFO_GVA,True)
        wr(INSTANCE+19*4,1<<16,True)
        wr(INSTANCE+128*4,PDB_PHYS,True)
        wr(INSTANCE+129*4,0,True)

        # A single small-GMMU page directory with GPU VA pages 2 and 3.
        # Encoding follows the donor implementation: valid/vol_small bits 0/2,
        # PTE address in bits 4+; valid 4KiB PTE maps physical page.
        wr(PDB_PHYS,0,True)
        pde_hi=((PT_PHYS>>12)<<4)|0x5
        wr(PDB_PHYS+4,pde_hi,True)
        pte2=((GPFIFO_PHYS>>12)<<4)|1
        pte3=((PUSH_PHYS>>12)<<4)|1
        wr(PT_PHYS+2*8,pte2,True)
        wr(PT_PHYS+2*8+4,0,True)
        wr(PT_PHYS+3*8,pte3,True)
        wr(PT_PHYS+3*8+4,0,True)

        # GPFIFO entry: low GPU-VA pointer / command length in units of words.
        wr(GPFIFO_PHYS,PUSH_GVA,True)
        wr(GPFIFO_PHYS+4,3<<10,True)
        # NON_INC/INC method header; one SyncptAction increment for ID 1.
        # Header sec_op=1, arg count 1, method=0xb2; then end PB segment.
        wr(PUSH_PHYS,0x200100B2,True)
        wr(PUSH_PHYS+4,(1<<20)|1,True)
        wr(PUSH_PHYS+8,0xE0000000,True)

        # Bind channel to RAMFC instance; enable USERD only after negative.
        ccsr=0x80000000|(INSTANCE>>12)
        wr(CCSR,ccsr)
        before=rd(SYNCPOINT)
        wr(USERD_GP_PUT,1)
        denied=rd(SYNCPOINT)
        if denied!=before:
            raise RuntimeError("invalid BAR1 gate unexpectedly executed command")
        # Bring put index back to zero while BAR1 disabled.
        wr(USERD_GP_PUT,0)
        wr(BAR1_BASE_REGISTER,0x10000000)
        wr(USERD_GP_PUT,1)
        final=rd(SYNCPOINT)
        gp_get=rd(USERD_GP_GET)
        if final!=initial+1:
            # Control probe: direct Host1x syncpoint CPU increment. If it works,
            # the unsatisfied result is upstream in GPU channel/GMMU/command decoding.
            direct_before=rd(SYNCPOINT)
            wr(0x50000000+0x2100+0xF60,0x2)
            direct_after=rd(SYNCPOINT)
            raise RuntimeError("GPU FIFO missing host1x effect: before=%#x gpu_final=%#x direct_before=%#x direct_after=%#x userd_get=%#x userd_put=%#x ccsr=%#x bar1=%#x"%(initial,final,direct_before,direct_after,gp_get,rd(USERD_GP_PUT),rd(CCSR),rd(BAR1_BASE_REGISTER)))
        if gp_get!=1:
            raise RuntimeError("GPFIFO consumption index mismatch: "+hex(gp_get))
        result={
            "pass":True,"gpu_id":"0x12b000a1",
            "syncpoint_before":initial,"syncpoint_with_bar1_disabled":denied,
            "syncpoint_after_synthetic_gpu_command":final,
            "consumed_gpfifo_get":gp_get,
            "gmmu_pdb_phys":hex(PDB_PHYS),"gmmu_page_table_phys":hex(PT_PHYS),
            "fifo_va":hex(GPFIFO_GVA),"pushbuf_va":hex(PUSH_GVA),
            "command_words":["0x200100b2","0x00100001","0xe0000000"],
            "guest_cpu_paused":True
        }
    except Exception as exc:
        error=str(exc)
        result={"pass":False,"error":error}
    finally:
        prior=proc.poll()
        if prior is None:proc.terminate()
        try:
            _,stderr=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _,stderr=proc.communicate(timeout=5)
        OUT.joinpath("qtest-gpfifo-trace.json").write_text(json.dumps({
            "command":command,"events":events,"stderr_tail":stderr[-10000:],
            "prior_exit":prior,"final_exit":proc.returncode},indent=2)+"\n")
    return result

def main():
    OUT.mkdir(exist_ok=True)
    actual=sha(QEMU)
    if actual!=SHA:raise RuntimeError("QEMU binary integrity failed: "+actual)
    trial_result=trial()
    verdict={
        "schema":"cre.jfl.synthetic-gpfifo-host1x/1",
        "donor":"yellows8/tegra_qemu@1e835d58bbf9ad818047ceba2257f1dcbda3911b",
        "qemu_sha256":actual,
        "binary_provenance":"public GitHub Actions run 46332654474 artifact 15339185789",
        "fidelity":"F2_SYNTHETIC_GPFIFO_HOST1X_COMMAND_EXECUTION" if trial_result["pass"] else "F1_DEVICE_MODEL_ONLY",
        "synthetic_gpfifo_guest_memory":True,
        "shader_execution":False,"rendering":False,
        "original_nvidia_firmware_executed":False,
        "hardware_fidelity_verified":False,
        "trial":trial_result,"pass":trial_result["pass"]
    }
    OUT.joinpath("verdict.json").write_text(json.dumps(verdict,indent=2)+"\n")
    trace=json.loads(OUT.joinpath("qtest-gpfifo-trace.json").read_text())
    extra=OUT.joinpath("gpu-guest-errors.log")
    print(json.dumps({"pass":verdict["pass"],"fidelity":verdict["fidelity"],"trial":trial_result,
                      "gpu_guest_error_log":extra.read_text(errors="replace")[-2800:] if extra.exists() else "MISSING",
                      "stderr_tail":trace.get("stderr_tail","")[-1200:],
                      "last_qtest_events":trace.get("events",[])[-12:]},indent=2))
    if not verdict["pass"]:sys.exit(1)

if __name__=="__main__":
    main()
