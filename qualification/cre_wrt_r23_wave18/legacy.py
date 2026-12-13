#!/usr/bin/env python3
"""Static legacy W8964 external-service callsite comparison.
Public pinned donors, no raw firmware persisted, no resident ROM or execution claim.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

DONOR=Path("historical-lineage/qualification/cre_wrt_r23_wave17/lineage.py")
PIN="ec8a52393b25b15e407d9f667fb4fd2f974ebf58"
BLOB="7addf8e7b2e36a06a1119b49f2b9bb821b7b73da"
def require(x,m):
    if not x: raise ValueError(m)

def load_donor():
    require(subprocess.check_output(["git","-C","historical-lineage","rev-parse","HEAD"],text=True,timeout=10).strip()==PIN,"donor commit")
    src=DONOR.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==BLOB,"donor blob")
    sys.path.insert(0,str(DONOR.resolve().parent))
    import lineage
    return lineage

SOURCES=[
    ("9.3.2.12","db97edf20fadea2617805006f5230665fadc6a8c","19665d4c516bca0a46d7a139f1c1ed9c65d4db8b",0x229c),
    ("9.1.2.5","5fac04c8f9b1631d9c402c79b65342be251faaaa","f0a60c7cab8116c6aed652ed926baaa13b967be7",0x22d4),
    ("7.8.0.4","0aaa391b2042080410f4299889c0c6adecd6fe65","021d067ade42727ffc3d135c8b8a60390cd67f71",0x858),
    ("7.8.0.3","d021212433b8a6ee416118620b17c41483f4afa9","cf58bab8af8f881e11328213d7961769551ff2e4",0x858)
]
TARGET=0xffff4c58

def local_setup(code,pc,word):
    # Decode a narrow lexical window, not a full CFG or proof of reachability.
    sp_arg=[hex(a) for a in range(pc-8,pc,4) if word(code,a)==0xe1a0100d] # ARM MOV r1,sp
    adds=[]
    zero=[]
    for a in range(pc-20,pc,4):
        w=word(code,a)
        if w==0xe3a03000:zero.append(a)
        # ADD immediate, unconditional, no flag update; Rd=r2, imm=4
        if w&0xfff0ffff==0xe2802004:
            adds.append({"pc":hex(a),"base_register":(w>>16)&15,"addend":4})
    return {"r1_from_sp_in_preceding_two_words":sp_arg,
      "r3_zero_assignment_in_preceding_five_words":[hex(a) for a in zero],
      "r2_add_immediate_candidates":adds,
      "entry_path_or_abi_equivalence_proven":False}

def main():
    report={"schema":"rdte.w8964.legacy-callsite/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"STATIC_ALIGNED_BRANCH_AND_LOCAL_SETUP_ONLY","resident_code_proven":False,
      "original_firmware_executed":False,"physical_access":False,"full_cre":False}
    try:
        l=load_donor()
        for label,commit,blob,expected in SOURCES:
            data=l.acquire(commit,blob); n,ranges=l.parse(data); code=bytes(ranges[0][2])
            if label=="9.3.2.12":
                require(l.sha(data)==l.BASE_SHA and l.sha(code)==l.LOW_SHA,"baseline identity")
            calls=[]; high=set(); count=0
            for pc in range(0,len(code)-3,4):
                w=l.word(code,pc)
                if w>>25!=0x7d:continue
                dest=l.branch(w,pc)
                if dest>=0xffff0000:high.add(dest);count+=1
                if dest==TARGET:calls.append(pc)
            require(calls==[expected],"unique expected BLX candidate did not reproduce")
            require(not any(a<=TARGET and TARGET+2<=b for a,b,_ in ranges),"target unexpectedly downloaded")
            setup=local_setup(code,expected,l.word)
            if label.startswith("7.8") or label=="9.3.2.12":
                require(setup["r1_from_sp_in_preceding_two_words"] and setup["r3_zero_assignment_in_preceding_five_words"] and setup["r2_add_immediate_candidates"],"local setup mismatch")
            report["cases"].append({"version":label,"source_commit":commit,"git_blob":blob,"sha256":l.sha(data),"records":n,
              "candidate_pc":hex(expected),"thumb_target":hex(TARGET),"target_in_download_ranges":False,
              "high_aligned_blx_word_candidates":count,"distinct_high_candidate_targets":len(high),"local_setup":setup})
        require(len({x["sha256"] for x in report["cases"]})==4,"duplicate images")
        report["verdict"]="PASS_PINNED_LEGACY_CALLSITE_COMPARISON"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-w8964-legacy");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__": raise SystemExit(main())
