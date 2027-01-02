#!/usr/bin/env python3
"""Original SD8887 initialization-table selection in isolated QEMU slices.
No preceding peripheral operation, CP15 write, descriptor routine or native boot executed.
"""
import hashlib
import json
from pathlib import Path
import subprocess
from collections import Counter
from slice_donor import require,qemu_donor,fixture,run_slice,QEMU

PATH=[0x44,0x4c,0x50,0x54,0x58,0x5c,0x60,0x64,0x68,0x6c]
BASE=0x7c
WIDTH=16

def classify(q,im):
    entry,_=q.prove_slice(im)
    require(q.word(im,entry+20)==0xee010f10,"CP15 form")
    w=q.word(im,entry+24)
    require(w&0xfffff000==0xe59ff000 and q.word(im,entry+32+(w&4095))==PATH[0],"reset target")
    require(q.word(im,0x44)==0xea000000,"initial branch form")
    forms={0x4c:0xe28f0028,0x50:0xe8900c00,0x54:0xe08aa000,0x58:0xe08bb000,
      0x5c:0xe24a7001,0x60:0xe15a000b,0x68:0xe8ba000f}
    require(all(q.word(im,a)==w for a,w in forms.items()),"table instruction form")
    require(q.word(im,0x64)>>24==0x0a,"table-empty branch form")
    start=BASE+q.word(im,BASE);end=BASE+q.word(im,BASE+4)
    require(0<=start<end<=len(im) and start%4==0 and (end-start)%WIDTH==0 and end-start<=1024,"bounded nonempty table")
    rows=[[q.word(im,a+4*i) for i in range(4)] for a in range(start,end,WIDTH)]
    selectors=Counter(hex(row[3]) for row in rows)
    return start,end,rows[0],dict(sorted(selectors.items()))

def main():
    report={"schema":"rdte.sd8887.original-initialization-table-selection/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_READ_ONLY_TABLE_SELECTION_SLICE",
      "synthetic_initial_gprs":True,"preceding_peripheral_or_cp15_executed":False,
      "record_routines_executed":False,"record_semantics_proven":False,"native_boot":False,
      "physical_access":False,"full_cre":False}
    try:
        q=qemu_donor();l=q.load_donor()
        report["qemu_version"]=subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0]
        for label,commit,size,digest,nloads,nsplits in l.SOURCES:
            _,data=l.obtain(commit,size,digest);groups,splits,counts=l.parse(data)
            require(counts[1]==nloads and len(splits)==nsplits and len(groups)==nsplits+1,"source framing")
            for i,records in enumerate(groups):
                normalized=records[0][0]>>28==10
                im=q.region_image(records,normalized);start,end,first,selectors=classify(q,im)
                for pc,word in ((0x44,0),(0x68,0),(BASE+4,q.word(im,BASE))):
                    bad=bytearray(im);bad[pc:pc+4]=word.to_bytes(4,"little")
                    try:classify(q,bad)
                    except (ValueError,AssertionError):pass
                    else:raise AssertionError("altered slice or empty-table control accepted")
                observations=[]
                for seed in (0x12345678,0xfedcba98):
                    init=fixture(seed,PATH[0])
                    r=run_slice(q,im,init,PATH,[BASE,BASE+4]+[start+4*j for j in range(4)])
                    expect=init.copy();expect[:4]=first;expect[7]=start-1;expect[10]=start+WIDTH
                    expect[11]=end;expect[15]=PATH[-1]
                    require(r==expect,"table-selection register mismatch")
                    observations.append({"first_record_registers":[hex(x) for x in r[:4]],
                      "table_cursor_after_load":hex(r[10]),"table_end":hex(r[11]),"stop_pc":hex(r[15]),
                      "other_gprs_as_expected":True})
                require(observations[0]==observations[1],"seed disagreement")
                report["cases"].append({"version":label,"source_commit":commit,"sha256":digest,"group":i,
                    "normalized":normalized,"low_sha256":hashlib.sha256(im).hexdigest(),
                    "table_start":hex(start),"table_end":hex(end),"record_width":WIDTH,"record_count":(end-start)//WIDTH,
                    "fourth_word_counts":selectors,"different_initial_gpr_seeds":2,"original_instructions_per_trial":len(PATH)-1,
                    "static_negative_controls":3,"observed":observations[0]})
        require(len(report["cases"])==5 and sum(x["record_count"] for x in report["cases"])==29,"prior static counts")
        report["verdict"]="PASS_QEMU_ORIGINAL_INITIALIZATION_TABLE_SELECTION"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-sd8887-table");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True));return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
