#!/usr/bin/env python3
"""Reconstruct and classify pinned SD8887 downloader load ranges in memory.

Type-6 is an observed inter-image separator, NOT an independently proven
Bluetooth/WLAN assignment. This script executes no firmware instructions.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from urllib.request import Request, urlopen

SOURCES=[
    ("p189","78d2b16af093783d40f0b8990d5d9ede8c3281d3",616840,
     "5ee2f2e654772044929729730ca2089f34005dfd7e70fe0dea9014b4514345f8",778,1),
    ("p71","5e523f5cd672d8fae7cdbb147d0b1fb31119414d",695532,
     "0ad067059e5468638618802599bc95d4739f9902e07374de128188ee4031e813",926,1),
    ("p5","3f82fcb36865850b733084e0c166bec99cf624a6",391772,
     "73c964cec3cd21884c42833cd2bacc47efb75038bbd8678d0170eb3c46b69801",380,0),
]
OUT=Path(os.getenv("CRE_8887_SEGMENTS","/tmp/cre-wrt-r11-8887"))
OUT.mkdir(parents=True,exist_ok=True)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def parse(data):
    pos=0; groups=[[]]; type_counts=collections.Counter(); markers=[]
    while pos < len(data):
        if len(data)-pos<16:
            raise ValueError("partial record header")
        typ,address,size,ck=struct.unpack_from("<IIII",data,pos)
        type_counts[typ]+=1
        if typ==1:
            if size<4 or pos+16+size>len(data):
                raise ValueError("truncated load payload")
            payload=data[pos+16:pos+16+size-4]
            groups[-1].append((address,payload))
            pos+=16+size
        elif typ==6:
            if size!=0 or not groups[-1]:
                raise ValueError("malformed or empty type-6 split")
            markers.append({"file_offset":pos,"records_before":sum(len(x) for x in groups)})
            groups.append([])
            pos+=16
        elif typ==4:
            if len(data)!=pos+16 or size!=0:
                raise ValueError("terminal not at file end")
            pos+=16
            break
        else:
            raise ValueError("unsupported record type "+str(typ))
        if type_counts[1]>5000:raise ValueError("record budget exceeded")
    if pos!=len(data) or type_counts[4]!=1 or any(not group for group in groups):
        raise ValueError("incomplete downloader stream")
    return groups,markers,type_counts

def characterize(records,index):
    sorted_records=sorted(records,key=lambda x:x[0])
    start_to_payload={}
    duplicate_count=0
    for addr,p in sorted_records:
        if addr in start_to_payload:
            duplicate_count+=1
        start_to_payload[addr]=p
    overlaps=0; ranges=[]
    for addr,payload in sorted_records:
        if not payload:continue
        end=addr+len(payload)
        if not ranges or addr>ranges[-1][1]:
            ranges.append([addr,end])
        else:
            if addr<ranges[-1][1]:overlaps+=1
            ranges[-1][1]=max(ranges[-1][1],end)
    first_addr,first_payload=records[0]
    candidate_arm=False
    first_words=[]
    if len(first_payload)>=16:
        first_words=[hex(x) for x in struct.unpack_from("<IIII",first_payload)]
        word=int(first_words[0],16)
        candidate_arm=(word&0xfffff000)==0xe59ff000
    joined_payload=digest(b"".join(x[1] for x in records))
    return {
        "group_index":index,"semantic_identity":"UNKNOWN",
        "load_records":len(records),"load_payload_bytes":sum(len(p) for _,p in records),
        "record_order_first_load_address":hex(first_addr),
        "record_order_first_four_words_le":first_words,
        "arm_exception_vector_style_first_word":candidate_arm,
        "address_class_top_nibble_counts":dict(sorted(collections.Counter(hex(addr>>28) for addr,_ in records).items())),
        "unique_start_addresses":len(start_to_payload),
        "duplicate_start_addresses":duplicate_count,
        "overlapping_record_intervals":overlaps,
        "contiguous_or_overlapping_regions":[{"start":hex(a),"end_exclusive":hex(b),"bytes_in_window":b-a}
                                            for a,b in ranges[:30]],
        "region_count":len(ranges),"record_payload_sha256":joined_payload,
        "interpretation":"Group boundaries and address intervals only; processor/BT/WLAN identity unproven"
    }

def obtain(commit,expected_length,expected_digest):
    url=f"https://raw.githubusercontent.com/NXP/mwifiex-firmware/{commit}/mrvl/sd8887_uapsta.bin"
    with urlopen(Request(url,headers={"User-Agent":"CRE-WRT-R11-sd8887-segments/1"}),timeout=50) as f:
        data=f.read(2_000_001)
    if len(data)!=expected_length or digest(data)!=expected_digest:
        raise RuntimeError("pinned public source identity mismatch")
    return url,data

def selftest():
    # A deliberately small synthetic split yields two independently mapped groups.
    a=struct.pack("<IIII",1,0xa0000000,8,0)+b"CODE"+b"XXXX"
    b=struct.pack("<IIII",1,0xc0000000,8,0)+b"DATA"+b"XXXX"
    split=struct.pack("<IIII",6,0,0,0)
    end=struct.pack("<IIII",4,0,0,0)
    groups,markers,counts=parse(a+split+b+end)
    assert len(groups)==2 and len(markers)==1 and counts[1]==2
    assert characterize(groups[0],0)["record_order_first_load_address"]=="0xa0000000"
    for bad in (a+split+b, a+split+b+end+b"X",a+split+b[:-1]):
        try:parse(bad)
        except ValueError:pass
        else:raise AssertionError("invalid downloader record accepted")

def main():
    report={"schema":"cre-wrt-sd8887-load-region-map-r11-v1",
            "claim_ceiling":"PINNED_DOWNLOADER_GROUP_AND_ADDRESS_MAP_ONLY",
            "stock_wrt_blob_identified":False,"processor_ISA_verified":False,
            "bluetooth_group_identified":False,"wlan_group_identified":False,
            "real_firmware_instructions_executed":False,
            "source_examples":[],"verdict":"NOT_RUN"}
    try:
        selftest()
        report["parser_negative_controls"]="PASS"
        for label,commit,size,dig,nloads,nsplits in SOURCES:
            url,data=obtain(commit,size,dig)
            groups,markers,counts=parse(data)
            if counts[1]!=nloads or counts[6]!=nsplits or counts[4]!=1:
                raise ValueError("accepted R10 record count disagree for "+label)
            report["source_examples"].append({
                "version":label,"source_url":url,"source_commit":commit,
                "firmware_sha256":dig,"size":size,
                "group_count":len(groups),"split_markers":markers,
                "record_types":{str(k):v for k,v in counts.items()},
                "groups":[characterize(g,i) for i,g in enumerate(groups)]})
        report["verdict"]="PASS_DOWNLOADER_GROUP_ADDRESS_MAP_ONLY"
    except Exception as exc:
        report["verdict"]="BLOCKED"
        report["error"]={"type":type(exc).__name__,"detail":str(exc)[:300]}
    (OUT/"8887-load-regions.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":report["verdict"],"versions":[{
        "v":x["version"],"groups":x["group_count"],
        "starts":[g["record_order_first_load_address"] for g in x["groups"]],
        "regions":[g["region_count"] for g in x["groups"]]
        } for x in report["source_examples"]],"error":report.get("error")}))
    return 0 if report["verdict"]=="PASS_DOWNLOADER_GROUP_ADDRESS_MAP_ONLY" else 1
if __name__=="__main__":
    sys.exit(main())
