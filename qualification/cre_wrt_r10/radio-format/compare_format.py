#!/usr/bin/env python3
"""Check SD8887 historical public firmware framing against a proven 88W8964 control.

A complete Marvell downloader record traversal is format evidence, not proof of
CPU architecture, exact stock WRT firmware, host ABI or BT functionality.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from urllib.request import Request, urlopen

SRC=[
 ("8964-control","https://raw.githubusercontent.com/kaloz/mwlwifi/db97edf20fadea2617805006f5230665fadc6a8c/bin/firmware/88W8964.bin",
 451040,"ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"),
 ("8887-p189","https://raw.githubusercontent.com/NXP/mwifiex-firmware/78d2b16af093783d40f0b8990d5d9ede8c3281d3/mrvl/sd8887_uapsta.bin",
 616840,"5ee2f2e654772044929729730ca2089f34005dfd7e70fe0dea9014b4514345f8"),
 ("8887-p71","https://raw.githubusercontent.com/NXP/mwifiex-firmware/5e523f5cd672d8fae7cdbb147d0b1fb31119414d/mrvl/sd8887_uapsta.bin",
 695532,"0ad067059e5468638618802599bc95d4739f9902e07374de128188ee4031e813"),
 ("8887-p5","https://raw.githubusercontent.com/NXP/mwifiex-firmware/3f82fcb36865850b733084e0c166bec99cf624a6/mrvl/sd8887_uapsta.bin",
 391772,"73c964cec3cd21884c42833cd2bacc47efb75038bbd8678d0170eb3c46b69801"),
]
OUTPUT=Path(os.getenv("CRE_RADIO_FORMAT_EVIDENCE","/tmp/cre-wrt-r10-format"))
OUTPUT.mkdir(parents=True,exist_ok=True)
REPORT={"schema":"cre-wrt-dual-radio-container-r10-v1",
        "claim_ceiling":"PINNED_PUBLIC_BINARY_FRAMING_ONLY",
        "stock_sd8887_identity_proven":False,"sd8887_isa_proven":False,
        "real_sd8887_firmware_execution":False,
        "physical_radio_used":False,"samples":[],"verdict":"NOT_RUN"}
MAXRECS=5000

def parse_download_records(data):
    # Header: little-endian type, load address, size, checksum. For load records
    # the last 4 bytes of size are a separate checksum. This mirrors the
    # independently proven 8964 format; it does NOT assume 8887 uses it.
    pos=0;loads=[];splits=[];counts=collections.Counter()
    if len(data)<16:return {"classification":"TOO_SHORT"}
    first=struct.unpack_from("<I",data)[0]
    if first not in (1,4,6):
        return {"classification":"NOT_MARVELL_8964_RECORD_START",
                "first_type_word":hex(first)}
    error=None
    while pos<len(data) and sum(counts.values())<MAXRECS:
        if pos+16>len(data):
            error="TRUNCATED_HEADER";break
        typ,addr,size,check=struct.unpack_from("<IIII",data,pos)
        counts[typ]+=1
        if typ==1:
            if size<4 or pos+16+size>len(data):
                error="INVALID_OR_TRUNCATED_LOAD";break
            loads.append({"offset":pos,"load_address":hex(addr),"payload_bytes":size-4})
            pos+=16+size
        elif typ==6:
            if size!=0:
                error="NONZERO_SPLIT_SIZE";break
            splits.append({"offset":pos,"after_load_count":len(loads)})
            pos+=16
        elif typ==4:
            pos+=16
            if pos!=len(data):error="BYTES_AFTER_TERMINAL_RECORD"
            break
        else:
            error=f"UNSUPPORTED_RECORD_TYPE_{typ}";break
    if error is None and (counts[4]!=1 or pos!=len(data)):
        error="NO_EXACT_TERMINATION_OR_LIMIT"
    return {"classification":"COMPLETE_DOWNLOADER_RECORDS" if error is None else "INCOMPLETE_OR_ALTERNATE_FRAMING",
            "error_or_unknown":error,"parsed_bytes":pos,"total_bytes":len(data),
            "record_type_counts":{str(k):v for k,v in counts.items()},
            "payload_total_bytes":sum(x["payload_bytes"] for x in loads),
            "distinct_load_addresses":len(set(x["load_address"] for x in loads)),
            "max_record_payload":max((x["payload_bytes"] for x in loads),default=0),
            "load_address_first_last": [loads[0]["load_address"],loads[-1]["load_address"]] if loads else [],
            "split_markers":splits[:25]}

def get(url,length,digest):
    with urlopen(Request(url,headers={"User-Agent":"CRE-WRT-public-R10-format/1"}),timeout=45) as resp:
        data=resp.read(2_000_001)
    actual=hashlib.sha256(data).hexdigest()
    if len(data)!=length or actual!=digest:
        raise RuntimeError("public source mismatch")
    return data

def negative_tests():
    # The W8964-style positive synthetic fixture uses type1 framing followed
    # by an unambiguous terminal type4 header with no trailer.
    load=struct.pack("<IIII",1,0,8,0)+b"ABCD"+b"ZZZZ"
    end=struct.pack("<IIII",4,0,0,0)
    assert parse_download_records(load+end)["classification"]=="COMPLETE_DOWNLOADER_RECORDS"
    assert parse_download_records(load+end)["payload_total_bytes"]==4
    assert parse_download_records(load+end+b"X")["classification"]=="INCOMPLETE_OR_ALTERNATE_FRAMING"
    assert parse_download_records(load[:-1])["classification"]=="INCOMPLETE_OR_ALTERNATE_FRAMING"
    assert parse_download_records(b"UNKNOWN HEADER"+b"?"*25)["classification"]=="NOT_MARVELL_8964_RECORD_START"

try:
    negative_tests()
    REPORT["parser_synthetic_tests"]="PASS"
    for label,url,length,expected in SRC:
        payload=get(url,length,expected)
        summary=parse_download_records(payload)
        REPORT["samples"].append({
            "name":label,"source_url":url,
            "sha256":expected,"size":length,
            "first_four_words_le":[hex(v) for v in struct.unpack_from("<IIII",payload,0)],
            "framing":summary,
            "notes":"No ISA, execution or stock identity conclusion from framing"}
        )
    primary=REPORT["samples"][0]["framing"]
    if not(primary["classification"]=="COMPLETE_DOWNLOADER_RECORDS" and
           primary["record_type_counts"].get("1")==855 and
           primary["record_type_counts"].get("4")==1):
        raise RuntimeError("previously accepted 88W8964 format control not reproduced")
    REPORT["verdict"]="PASS_PINNED_CONTAINER_DIFFERENTIAL_ONLY"
except Exception as exc:
    REPORT["verdict"]="BLOCKED"
    REPORT["error"]={"type":type(exc).__name__,"message":str(exc)[:320]}
(OUTPUT/"dual-radio-format.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],"formats":[
    {"chip":x["name"],"framing":x["framing"]["classification"],
     "records":x["framing"].get("record_type_counts")} for x in REPORT["samples"]],
    "error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_PINNED_CONTAINER_DIFFERENTIAL_ONLY" else 1)
