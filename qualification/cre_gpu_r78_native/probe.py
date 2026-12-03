#!/usr/bin/env python3
"""Reuse exact R05 QTest harness, preserve raw terminal evidence, test R78 arms."""
import hashlib
import json
import os
import pathlib
import sys

def need(ok,message):
    if not ok:
        raise ValueError(message)

binary,out,oldprobe=map(pathlib.Path,sys.argv[1:])
binary=binary.resolve()
out=out.resolve()
oldprobe=oldprobe.resolve()
out.mkdir(parents=True,exist_ok=False)
raw=oldprobe.read_bytes()
need(hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()=="b750e9ca5ed0751c59d326bb1a64bb7c56ec252f",
     "exact R05 harness")
src=raw.decode()
anchor="                raw_stderr = errors.read()"
need(src.count(anchor)==1,"raw evidence anchor")
src=src.replace(anchor,anchor+'\n                (output / f"{label}-qtest.stderr").write_text(raw_stderr)',1)
scope={"__name__":"r78_pinned_r05","__file__":str(oldprobe)}
exec(compile(src,str(oldprobe),"exec"),scope)
run=scope["execute"]
code=scope["CODE"]
sentinel=scope["SENTINEL"]
result=scope["RESULT"]
pte=scope["PTE"]
qmd=scope["QMD"]
digest=hashlib.sha256(binary.read_bytes()).hexdigest()
os.environ.pop("CRE_GPU_R78_COMPARE",None)
records={}
# Existing legacy mode must remain operational without the new opt-in.
records["legacy_default_off"]=run(binary,out,"legacy_default_off",0xaf,0xffffffff,2,
                                  expected=1,expected_markers=scope["SUCCESS"])
scope["NATIVE"]={
    code+0x10:0xeed4200000070002,code+0x18:0xeed4200000470003,
    code+0x28:0x5b62038000370207,code+0x30:0x5c10000000300202,
    code+0x38:0xeedc200000800002,
}
os.environ["CRE_GPU_R78_COMPARE"]="1"
prefix=["descriptor_fetch va=0x5000"]+[f"instruction_fetch va=0x{x:x}" for x in (0x6010,0x6018,0x6028,0x6030,0x6038)]+["executed_ldg va=0x7000","executed_ldg va=0x7004"]
taken=prefix+["executed_isetp_true va=0x6028","executed_iadd va=0x6030"]
skipped=prefix+["executed_isetp_false va=0x6028","skipped_iadd va=0x6030","skipped_stg va=0x6038"]
readonly=(pte+7*8,((result>>12)<<4)|5)
arms=[
    ("true_small",0xaf,1,2,None,True,3,taken+["executed_stg va=0x7008"]),
    ("true_wrap",0xaf,0x80000000,0xffffffff,None,True,0x7fffffff,taken+["executed_stg va=0x7008"]),
    ("false_unsigned",0xaf,0xffffffff,2,None,True,None,skipped),
    ("false_equal",0xaf,7,7,None,True,None,skipped),
    ("true_readonly",0xaf,1,2,readonly,True,None,taken+["refused_stg va=0x7008"]),
    ("false_readonly",0xaf,9,2,readonly,True,None,skipped),
    ("bad_compare",0xaf,1,2,(code+0x28,0),True,None,
      ["descriptor_fetch va=0x5000","instruction_fetch va=0x6010","instruction_fetch va=0x6018","refused_opcode va=0x6028"]),
    ("bad_qmd",0xaf,1,2,(qmd+72,0x10016),True,None,
      ["descriptor_fetch va=0x5000","refused_descriptor va=0x5000"]),
    ("plain_pcas",0xae,1,2,None,True,None,[]),
    ("all_disabled",0xaf,1,2,None,False,None,[]),
]
for label,method,left,right,mutation,enabled,expected,markers in arms:
    rec=run(binary,out,label,method,left,right,mutation=mutation,native=enabled,
            expected=expected,expected_markers=markers)
    records[label]=rec
    # Second independent numeric oracle, not the marker or model-provided value.
    observed=rec["guest_ram_independent_readback"]
    if label in ("true_small","true_wrap"):
        need(left<right and observed["result"]==(left+right)&0xffffffff,"numeric oracle")
    else:
        need(observed["result"]==sentinel,"refusal/skip modified sentinel")
    need(observed["before_guard"]==observed["after_guard"]==sentinel and observed["input_left"]==left and observed["input_right"]==right,
         "guard or operand change")
need(hashlib.sha256(binary.read_bytes()).hexdigest()==digest,"binary changed")
summary={"classification":"PASS","scope":"isolated paused QTest fixed five-word native model",
         "binary_sha256":digest,"r78_positive_stores":2,"r78_negative_or_skip":8,
         "legacy_regression":1,"native_r75":"NOT_RUN","guest_driver":False,"physical_gpu":False,
         "live_cre_admission":False,"arms":{}}
for label,rec in records.items():
    # R05 harness owns qtest_closed from observed terminal; this wrapper retains stderr.
    # Its historical workload label does not describe the new five-word arm.
    rec["workload"]="R05_FIXED_FOUR_OP" if label=="legacy_default_off" else "R78_FIXED_FIVE_OP"
    rec["mode"]="r05_legacy" if label=="legacy_default_off" else ("disabled" if label=="all_disabled" else "r78_fixed")
    trace=out/(label+"-qtest.json")
    trace.write_text(json.dumps(rec,indent=2)+"\n")
    summary["arms"][label]={"result":rec["guest_ram_independent_readback"]["result"],
        "markers":rec["qemu_device_markers"],"event_count":len(rec["qtest_events"]),
        "exit":rec["qemu_exit"],"qtest_closed":rec["qtest_closed"],
        "trace_sha256":hashlib.sha256(trace.read_bytes()).hexdigest(),
        "stderr_sha256":hashlib.sha256((out/(label+"-qtest.stderr")).read_bytes()).hexdigest()}
(out/"result.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
print("R78_NATIVE",json.dumps(summary,sort_keys=True))
