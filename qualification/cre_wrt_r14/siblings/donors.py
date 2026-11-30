#!/usr/bin/env python3
"""Real public 88W8864/8897/8964/8997 firmware donor corpus, exact provenance.

Only hashes, record counts/load maps and bounded exact helper-code anchors are
exported. No donor is assumed to share the target's ISA/RTOS or MMIO semantics.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from urllib.request import Request,urlopen

PIN="db97edf20fadea2617805006f5230665fadc6a8c"
ROOT="https://raw.githubusercontent.com/kaloz/mwlwifi/"+PIN+"/bin/firmware/"
SOURCES=[
 ("88W8864",118788,"505f78725910aae63f8d001ccd824c0f1ef129da"),
 ("88W8897",489932,"a3b10c5c1f482e7cc4caa9519104bbcc4f2a85a2"),
 ("88W8964",451040,"19665d4c516bca0a46d7a139f1c1ed9c65d4db8b"),
 ("88W8997",176684,"b31b370152ce41d08059bb3878a6eb1bf5d6979a")
]
REFERENCE_SHA256="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
OUT=Path(os.getenv("CRE_MWL_DONOR_OUT","/tmp/cre-wrt-r14-mwl-donors"))
OUT.mkdir(parents=True,exist_ok=True)
REPORT={"schema":"cre-wrt-mwlwifi-four-binary-donors-r14-v1",
        "source_repo":"kaloz/mwlwifi","pinned_source_commit":PIN,
        "claim_ceiling":"PINNED_PUBLIC_FIRMWARE_FORMAT_AND_EXACT_BYTE_ANCHORS_ONLY",
        "target_firmware_isa_transfer_proven":False,
        "target_firmware_handler_transfer_proven":False,
        "physical_radio_used":False,"source_binaries":[],
        "pairwise_target_helper_anchors":[],"verdict":"NOT_RUN"}

def gitblob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def acquire(name,expected_size,expected_git_sha):
    url=ROOT+name+".bin"
    with urlopen(Request(url,headers={"User-Agent":"CRE-WRT-public-sibling-binary-R14/1"}),timeout=50) as resp:
        data=resp.read(2_000_001)
    if len(data)!=expected_size or gitblob(data)!=expected_git_sha:
        raise RuntimeError("pinned firmware Git blob or length mismatch "+name)
    return url,data

def parse(data):
    p=0;counts=collections.Counter();loads=[];separators=[];errors=[]
    for _ in range(5000):
        if p+16>len(data):
            errors.append("MISSING_HEADER");break
        typ,addr,size,checksum=struct.unpack_from("<IIII",data,p)
        counts[typ]+=1
        if typ==1 and 4<=size and p+16+size<=len(data):
            loads.append((addr,data[p+16:p+16+size-4]))
            p+=16+size
        elif typ==6 and size==0:
            separators.append({"file_offset":p,"loaded_so_far":len(loads)})
            p+=16
        elif typ==4 and size==0:
            p+=16
            if p!=len(data):errors.append("TRAILING_BYTES")
            break
        else:
            errors.append("UNRECOGNIZED_OR_TRUNCATED_RECORD");break
    if p!=len(data) or counts[4]!=1: errors.append("INCOMPLETE_OR_NO_TERMINATOR")
    return loads,counts,separators,sorted(set(errors))

def lowimage(loads,max_bytes=0x100000):
    # Use only actual verified downloader payloads. Unwritten bytes are not
    # valid evidence even when contained in a reconstructed buffer.
    data=bytearray(max_bytes)
    valid=bytearray(max_bytes)
    overlap=0
    for addr,p in loads:
        if addr>=max_bytes or addr+len(p)>max_bytes:continue
        if any(valid[addr:addr+len(p)]):overlap+=1
        data[addr:addr+len(p)]=p
        valid[addr:addr+len(p)]=b"\x01"*len(p)
    return data,valid,overlap

def helper_at(data,valid,addr,length):
    if valid[addr:addr+length] != bytearray([1])*length:
        raise RuntimeError("target helper bytes not all reconstructed")
    return bytes(data[addr:addr+length])

def find_exact(blob,valid,needle,limit=24):
    found=[]
    start=0
    while True:
        pos=blob.find(needle,start)
        if pos<0:break
        if all(valid[pos:pos+len(needle)]):
            found.append(hex(pos))
            if len(found)>=limit:break
        start=pos+1
    return found

def negative_test():
    # An altered source payload must violate its canonical git blob identity.
    sample=b"firmware"
    assert gitblob(sample)!=gitblob(sample+b"0")
    # A malformed record terminator may not become a complete record stream.
    assert parse(struct.pack("<IIII",4,0,0,0)+b"x")[3]

try:
    negative_test()
    buffers={}
    for name,size,blobsha in SOURCES:
        url,binary=acquire(name,size,blobsha)
        sha=hashlib.sha256(binary).hexdigest()
        loads,counts,splits,errors=parse(binary)
        if name=="88W8964":
            if sha!=REFERENCE_SHA256 or len(loads)!=855 or errors:
                raise RuntimeError("accepted 88W8964 parser control no longer reproduces")
        low,valid,overlaps=lowimage(loads)
        report={
            "chip":name,"source_url":url,"bytes":len(binary),"git_blob_sha1":blobsha,
            "sha256":sha,"record_classification":"COMPLETE_MARVELL_DOWNLOADER" if not errors else "ALTERNATE_OR_UNKNOWN",
            "record_type_counts":{str(k):v for k,v in sorted(counts.items())},
            "record_parse_errors":errors,
            "split_markers":splits[:8],
            "load_record_count":len(loads),
            "loaded_payload_bytes":sum(len(payload) for _,payload in loads),
            "load_start_min_max":[hex(min(a for a,_ in loads)),hex(max(a for a,_ in loads))] if loads else [],
            "low_1MiB_record_overlap_count":overlaps,
            "vector_first_word_arm_style":bool(loads and len(loads[0][1])>=4 and int.from_bytes(loads[0][1][:4],"little") in (0xe59ff520,0xe59ff01c))
        }
        REPORT["source_binaries"].append(report)
        buffers[name]=(low,valid)
    # Exact helper bytes are only a reproducible similarity query, not a
    # transfer of runtime semantics or known matching function addresses.
    ref,mask=buffers["88W8964"]
    for function,address in (("bbp_read",0x7bf0),("bbp_write",0x7c14)):
        for n in (12,20,32):
            signature=helper_at(ref,mask,address,n)
            for name,_,_ in SOURCES:
                if name=="88W8964":continue
                image,occupied=buffers[name]
                REPORT["pairwise_target_helper_anchors"].append({
                    "target_function":function,"target_offset":hex(address),
                    "donor_chip":name,"window_bytes":n,
                    "donor_exact_match_offsets":find_exact(image,occupied,signature),
                    "interpretation":"Exact code bytes only, not an inferred function/calling convention"
                })
    REPORT["verdict"]="PASS_PINNED_MARVELL_FIRMWARE_DONOR_CENSUS_ONLY"
except Exception as e:
    REPORT["verdict"]="BLOCKED_OR_SOURCE_MISMATCH"
    REPORT["error"]={"type":type(e).__name__,"detail":str(e)[:500]}
(OUT/"mwlwifi-binary-donor-evidence.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],
                  "firmwares":[{"chip":s["chip"],"size":s["bytes"],
                                "records":s["load_record_count"],
                                "complete":s["record_classification"],
                                "split_count":len(s["split_markers"])}
                               for s in REPORT["source_binaries"]],
                  "helper_matches":sum(bool(x["donor_exact_match_offsets"]) for x in REPORT["pairwise_target_helper_anchors"]),
                  "error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_PINNED_MARVELL_FIRMWARE_DONOR_CENSUS_ONLY" else 1)
