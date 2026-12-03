#!/usr/bin/env python3
"""Independent synthetic loader-range safety qualification.

This wraps a format parser with a deliberately conservative admission check.
It does not generate any vendor-admissible image, validate its checksum,
execute firmware, or open a device interface. All payloads are test data.
"""
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"cre_wrt_r11"/"sd8887"))
from segments import parse

OUT=Path("out-loader-range")
OUT.mkdir(exist_ok=True)
PAGE=4096
MAX_PAGES=32
report={
    "schema":"rdte.synthetic-loader-range-policy/1",
    "claim_ceiling":"SYNTHETIC_OFFLINE_RANGE_ADMISSION_ONLY",
    "vendor_checksum_verified":False,"native_loader_executed":False,
    "firmware_executed":False,"firmware_replaced":False,
    "f4_accepted":False,"physical_device_or_rf":False,
    "cases":[],"verdict":"NOT_RUN",
}

def frame(groups):
    raw=bytearray()
    for i,group in enumerate(groups):
        if i:
            raw.extend(struct.pack("<IIII",6,0,0,0))
        for address,payload in group:
            raw.extend(struct.pack("<IIII",1,address,len(payload)+4,0))
            raw.extend(payload)
            raw.extend(b"TEST")
    raw.extend(struct.pack("<IIII",4,0,0,0))
    return bytes(raw)

def admit_ranges(raw, normalize_groups):
    groups,_,_=parse(raw)
    if len(groups)>2 or len(normalize_groups)!=len(groups):
        raise ValueError("GROUP_COUNT")
    receipts=[]
    for group,normalize in zip(groups,normalize_groups):
        intervals=[]
        for address,data in group:
            if not data:
                raise ValueError("EMPTY_PAYLOAD")
            end=address+len(data)
            if end>1<<32:
                raise ValueError("RAW_WRAP")
            mapped=address
            if normalize and address>>28==0xa:
                if end>0xb0000000:
                    raise ValueError("NORMALIZATION_BOUNDARY")
                mapped=address&0x0fffffff
            if mapped+len(data)>1<<32:
                raise ValueError("CPU_WRAP")
            intervals.append((mapped,mapped+len(data)))
        intervals.sort()
        for a,b in zip(intervals,intervals[1:]):
            if a[1]>b[0]:
                raise ValueError("OVERLAP_OR_ALIAS")
        pages=set()
        for a,b in intervals:
            lo,hi=a//PAGE,(b-1)//PAGE
            if hi-lo+1>MAX_PAGES:
                raise ValueError("PAGE_BUDGET")
            pages.update(range(lo,hi+1))
            if len(pages)>MAX_PAGES:
                raise ValueError("PAGE_BUDGET")
        receipts.append({"records":len(intervals),"pages":len(pages)})
    return receipts

def check(label,groups,normalize,expected=None):
    raw=frame(groups)
    try:
        result=admit_ranges(raw,normalize)
    except ValueError as ex:
        if str(ex)!=expected:
            raise
        report["cases"].append({"case":label,"denied":True,"reason":str(ex)})
    else:
        if expected is not None:
            raise AssertionError("unexpected admission: "+label)
        report["cases"].append({"case":label,"denied":False,"groups":result})

def main():
    data=b"abcd"
    check("single", [[(0x1000,data)]], [False])
    check("adjacent", [[(0x1000,data),(0x1004,data)]], [False])
    check("independent_groups_same_range", [[(0x1000,data)],[(0x1000,data)]], [False,False])
    check("normalized_group", [[(0xa0001000,data),(0xa0001004,data)]], [True])
    check("overlap", [[(0x1000,data),(0x1002,data)]], [False],"OVERLAP_OR_ALIAS")
    check("duplicate", [[(0x1000,data),(0x1000,data)]], [False],"OVERLAP_OR_ALIAS")
    check("normalized_alias", [[(0xa0001000,data),(0x1000,data)]], [True],"OVERLAP_OR_ALIAS")
    check("raw_wrap", [[(0xfffffffe,data)]], [False],"RAW_WRAP")
    check("normalization_boundary", [[(0xaffffffe,data)]], [True],"NORMALIZATION_BOUNDARY")
    check("empty", [[(0x1000,b"")]], [False],"EMPTY_PAYLOAD")
    check("large_record", [[(0x1000,b"x"*(PAGE*(MAX_PAGES+1)))]], [False],"PAGE_BUDGET")
    check("sparse_budget", [[(i*PAGE*2,data) for i in range(MAX_PAGES+1)]], [False],"PAGE_BUDGET")
    check("group_count", [[(0x1000,data)],[(0x1000,data)],[(0x1000,data)]], [False]*3,"GROUP_COUNT")
    assert len(report["cases"])==13 and sum(x["denied"] for x in report["cases"])==9
    report["verdict"]="PASS_SYNTHETIC_RANGE_POLICY_ONLY"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
