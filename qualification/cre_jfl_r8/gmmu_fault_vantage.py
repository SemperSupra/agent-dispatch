#!/usr/bin/env python3
"""CRE GMMU invalid-PTE actuator: modeled GPU command cannot write unmapped RAM.

Two isolated, identical native Tegra QEMU runs differ in precisely one synthetic
PTE validity bit. Does not exercise physical hardware, vendor firmware, or
GPU shader ISA. Exact public MAF identity binds the acquired QEMU bytes.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import selectors
import subprocess
import sys

GPU=0x57000000
DRAM=0x80000000
RAMFC,PDB,PTE,FIFO,PB,TARGET=[DRAM+x for x in (0x1000,0x3000,0x4000,0x5000,0x6000,0x7000)]
BAR1,PUT,GET=GPU+0x2254,GPU+0x1000000+35*4,GPU+0x1000000+34*4
PAYLOAD=0xBEEFCAFE

def session(qemu,case,out):
    argv=[str(qemu),"-machine","tegrax1","-m","1024",
          "-audio","driver=none","-nodefaults","-display","none",
          "-serial","none","-monitor","none","-d","guest_errors",
          "-D",str(out/(case+"-device-logs.txt")),"-S","-qtest","stdio"]
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    events=[]
    def cmd(command):
        if proc.poll() is not None:
            raise RuntimeError("QEMU premature termination "+str(proc.returncode))
        proc.stdin.write(command+"\n")
        proc.stdin.flush()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            if not sel.select(timeout=8):
                raise RuntimeError("Missing QTest response "+command)
        raw=proc.stdout.readline().strip()
        events.append({"command":command,"response":raw,"ordinal":len(events)})
        if not raw.startswith("OK"):
            raise RuntimeError("QTest request failed "+command+" "+repr(raw))
        number=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",raw)
        return int(number.group(1),16) if number else None
    def rd(addr):
        value=cmd("readl 0x%08x"%addr)
        if value is None:
            raise RuntimeError("Read missing value %#x"%addr)
        return value
    def wr(addr,val,verify=False):
        if cmd("writel 0x%08x 0x%08x"%(addr,val)) is not None:
            raise RuntimeError("Invalid write response")
        if verify and rd(addr)!=val:
            raise RuntimeError("Synthetic RAM setup mismatch at %#x"%addr)
    try:
        if rd(GPU)!=0x12B000A1:
            raise RuntimeError("Wrong GPU machine identity")
        words={
            RAMFC+18*4:0x2000,RAMFC+19*4:1<<16,
            RAMFC+128*4:PDB,RAMFC+129*4:0,
            PDB:0,PDB+4:((PTE>>12)<<4)|0x5,
            PTE+2*8:((FIFO>>12)<<4)|1,PTE+2*8+4:0,
            PTE+3*8:((PB>>12)<<4)|1,PTE+3*8+4:0,
            PTE+4*8:((TARGET>>12)<<4)|1 if case=="valid" else 0,
            PTE+4*8+4:0,
            FIFO:0x3000,FIFO+4:6<<10,
            PB:0x200406C0,PB+4:0,PB+8:0x4000,
            PB+12:PAYLOAD,PB+16:0,PB+20:0xE0000000,
            TARGET:0
        }
        for addr,value in sorted(words.items()):wr(addr,value,True)
        before=rd(TARGET)
        if before!=0:raise RuntimeError("Target not initially zero")
        wr(GPU+0x800000,0x80000000|(RAMFC>>12))
        # Negative actuator: no BAR1 means no GPU FIFO effect.
        wr(PUT,1)
        no_bar1=rd(TARGET)
        if no_bar1!=0:raise RuntimeError("Command executed with BAR1 disabled")
        wr(PUT,0)
        wr(BAR1,0x10000000)
        wr(PUT,1)
        observed=rd(TARGET)
        consumed=rd(GET)
        expected=PAYLOAD if case=="valid" else 0
        if observed!=expected or consumed!=1:
            raise RuntimeError("PTE case %s output=%#x, expected=%#x GP_GET=%d"%(
                case,observed,expected,consumed))
        return {
            "case":case,"pass":True,
            "source_pte_valid":case=="valid",
            "target_before":"0x0","target_without_bar1":"0x0",
            "target_after_submit":"0x%08x"%observed,
            "expected_after":"0x%08x"%expected,
            "gp_get":consumed,"cpu_stopped":True,
            "qtest_event_count":len(events)
        }
    finally:
        prior=proc.poll()
        if prior is None:proc.terminate()
        try:
            _,err=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();_,err=proc.communicate(timeout=5)
        (out/(case+"-qtest.json")).write_text(json.dumps({
            "argv":argv,"events":events,
            "exited_before_cleanup":prior,
            "final_exit":proc.returncode,
            "stderr_tail":err[-1600:]},indent=2)+"\n")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qemu",required=True)
    p.add_argument("--maf",required=True)
    p.add_argument("--out",required=True)
    a=p.parse_args()
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    src=Path("qualification/cre_jfl_r8/accelerator_vantage_reduce.py")
    spec=importlib.util.spec_from_file_location("cre_maf_bind",src)
    witness=importlib.util.module_from_spec(spec);spec.loader.exec_module(witness)
    model=witness.bind_foundry(a.maf,a.qemu)
    tests=[session(Path(a.qemu),mode,out) for mode in ("valid","invalid")]
    v,i=tests
    if not (v["target_after_submit"]=="0xbeefcafe"
            and i["target_after_submit"]=="0x00000000"
            and v["gp_get"]==1 and i["gp_get"]==1):
        raise RuntimeError("GMMU invalid mapping was not isolated")
    faultlog=(out/"invalid-device-logs.txt").read_text(errors="replace")
    source_notice=("tegra_gpu_parse_gpfifo()" in faultlog)
    verdict={
        "schema":"cre.accelerator.gmmu-fault-vantage/1",
        "pass":True,"fidelity":"F2_SYNTHETIC_INVALID_PTE_FAULT_CONTAINMENT",
        "maf_artifact":model,"source_revision":"1e835d58bbf9ad818047ceba2257f1dcbda3911b",
        "intentionally_invalid_page_table_entry":True,
        "negative_bar1_prevents_effect_in_both_cases":True,
        "invalid_gmmu_prevents_dma_payload":True,
        "fault_maybe_reported_in_emulator_log":source_notice,
        "fifo_consumption_on_error":1,
        "original_nvidia_firmware_executed":False,
        "physical_gpu_qualified":False,
        "device_internal_pagewalk_observed":False,
        "results":tests,
        "note":"Guest-visible memory effect is absent when output PTE is invalid despite FIFO get advance; does not establish a physical fault/IRQ or correct silicon behavior."
    }
    (out/"gmmu-fault-verdict.json").write_text(json.dumps(verdict,indent=2)+"\n")
    (out/"README.md").write_text(
       "# CRE GPU virtual-memory fault actuation\\n\\n"
       "Two real native QEMU sessions: mapped output produces BEEFCAFE; intentionally invalid PTE produces zero.\\n"
       "Both advance FIFO GET to 1, so FIFO index alone cannot certify command success.\\n"
       "Artifact input bound to existing MAF content-manifest candidate and verified source bytes.\\n"
       "No physical GPU, proprietary firmware, internal pagewalk or silicon fault timing.\\n")
    print(json.dumps({"pass":True,"valid_effect":v["target_after_submit"],
                      "invalid_effect":i["target_after_submit"],
                      "fifo_get_on_fault":i["gp_get"],
                      "fault_log_reported":source_notice,
                      "maf_digest":model["digest"]},indent=2))

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("GMMU_FAULT_VANTAGE_UNQUALIFIED: "+str(e),file=sys.stderr)
        raise
