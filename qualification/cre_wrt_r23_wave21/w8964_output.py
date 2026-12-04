#!/usr/bin/env python3
"""Original W8964 zero-return caller scratch-output alignment qualification.
Isolated post-call fixture: not execution of, or a substitute for, resident ROM.
"""
import json
from pathlib import Path
import subprocess
from scratch_donor import require,qemu_donor,lineage_donor,fixture,run_slice,QEMU

BASE=0x60010000
SP=BASE+0x100
PATH=[0x2308,0x230c,0x2310,0x2314,0x2318,0x231c,0x2320]
MASKS=(3,7,15,31)

def classify(l,im):
    forms=(0xe59d0000,0xe0801005,0xe2811004,0xe1d11005,0xe5010004,0xe58d1000)
    require(tuple(l.word(im,a) for a in PATH[:-1])==forms,"caller output instruction forms")

def main():
    report={"schema":"rdte.w8964.original-caller-output-alignment/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_SIX_INSTRUCTION_CALLER_SCRATCH_ONLY",
      "synthetic_stack_output_and_mask":True,"resident_service_executed":False,
      "resident_output_proven":False,"actual_allocator_success_proven":False,
      "native_boot":False,"physical_access":False,"full_cre":False}
    try:
        q=qemu_donor();l=lineage_donor()
        _,commit,blob=l.SOURCES[0];data=l.acquire(commit,blob);n,ranges=l.parse(data);im=bytes(ranges[0][2])
        require(l.sha(data)==l.BASE_SHA and l.sha(im)==l.LOW_SHA and n==856,"original identity")
        classify(l,im)
        for pc in PATH[:-1]:
            bad=bytearray(im);bad[pc:pc+4]=b"\0"*4
            try:classify(l,bad)
            except ValueError:pass
            else:raise AssertionError("altered caller form accepted")
        report.update({"source_commit":commit,"source_sha256":l.sha(data),"low_sha256":l.sha(im),
          "qemu_version":subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0],
          "static_negative_controls":6})
        for mask in MASKS:
            for residue in (0,1,mask):
                ptr=BASE+0x40+residue;aligned=(ptr+mask+4)&~mask
                require(BASE<=aligned-4 and aligned<=SP and aligned%(mask+1)==0 and aligned>=ptr+4,"scratch bounds")
                observations=[]
                for seed in (0x12345678,0xfedcba98):
                    init=fixture(seed,PATH[0]);init[0]=0;init[5]=mask;init[13]=SP
                    before=bytearray(((i*37+seed)&255) for i in range(512))
                    before[SP-BASE:SP-BASE+4]=ptr.to_bytes(4,"little")
                    expected=before.copy()
                    expected[aligned-4-BASE:aligned-BASE]=ptr.to_bytes(4,"little")
                    expected[SP-BASE:SP-BASE+4]=aligned.to_bytes(4,"little")
                    r,after=run_slice(q,im,init,PATH,[],bytes(before))
                    expect_regs=init.copy();expect_regs[0]=ptr;expect_regs[1]=aligned;expect_regs[15]=PATH[-1]
                    require(r==expect_regs and after==expected,"caller metadata or unrelated scratch mismatch")
                    observations.append({"aligned_offset":aligned-BASE,
                      "original_pointer_backlink_offset":aligned-4-BASE,
                      "stack_output_offset":SP-BASE,"other_scratch_as_expected":True,
                      "unrelated_gprs_unchanged":True,"stop_pc":hex(r[15])})
                require(observations[0]==observations[1],"seed disagreement")
                report["cases"].append({"alignment":mask+1,"input_residue":residue,
                  "different_initial_gpr_and_scratch_seeds":2,"original_instructions_per_trial":6,
                  "observed":observations[0]})
        require(len(report["cases"])==12,"case count")
        report["verdict"]="PASS_QEMU_ORIGINAL_CALLER_OUTPUT_SCRATCH"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-w8964-output");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True));return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
