#!/usr/bin/env python3
"""Qualify original caller return discrimination, not resident implementation."""
import json
from pathlib import Path
import subprocess
from slice_donor import require,qemu_donor,lineage_donor,fixture,run_slice,QEMU

START=0x22a0
BRANCH=0x22a4
VALUES=(0,1,0x7fffffff,0x80000000,0xffffffff)

def classify(l,im):
    require(l.word(im,START)==0xe1b07000,"MOVS r7,r0 mismatch")
    w=l.word(im,BRANCH)
    require(w>>24==0x0a,"BEQ immediate mismatch")
    zero=l.branch(w,BRANCH)
    require(zero==0x2308 and BRANCH+4==0x22a8,"branch destinations")
    return zero,BRANCH+4

def main():
    report={"schema":"rdte.w8964.original-caller-return-discrimination/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_TWO_INSTRUCTION_CALLER_SLICE_ONLY",
      "synthetic_return_inputs":True,"resident_service_executed":False,"resident_abi_proven":False,
      "caller_success_semantics_proven":False,"native_boot":False,"physical_access":False,"full_cre":False}
    try:
        q=qemu_donor();l=lineage_donor()
        _,commit,blob=l.SOURCES[0];data=l.acquire(commit,blob);n,ranges=l.parse(data);im=bytes(ranges[0][2])
        require(l.sha(data)==l.BASE_SHA and l.sha(im)==l.LOW_SHA and n==856,"original identity")
        zero,nonzero=classify(l,im)
        for pc in (START,BRANCH):
            bad=bytearray(im);bad[pc:pc+4]=b"\0"*4
            try:classify(l,bad)
            except ValueError:pass
            else:raise AssertionError("altered slice accepted")
        report.update({"source_commit":commit,"source_sha256":l.sha(data),"low_sha256":l.sha(im),
          "qemu_version":subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0],
          "static_negative_controls":2})
        for val in VALUES:
            observed=[]
            for seed in (0x12345678,0xfedcba98):
                init=fixture(seed,START);init[0]=val
                stop=zero if val==0 else nonzero
                regs=run_slice(q,im,init,[START,BRANCH,stop],[])
                expected=init.copy();expected[7]=val;expected[15]=stop
                require(regs==expected,"unexpected register effects")
                observed.append({"r7":hex(regs[7]),"stop_pc":hex(regs[15]),"other_gprs_unchanged":True})
            require(observed[0]==observed[1],"seed disagreement")
            report["cases"].append({"synthetic_r0":hex(val),"different_initial_gpr_seeds":2,
              "observed":observed[0],"stepped_original_instructions_per_trial":2})
        report["verdict"]="PASS_QEMU_ORIGINAL_RETURN_DISCRIMINATOR"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-w8964-return");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True));return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
