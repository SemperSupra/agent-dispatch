#!/usr/bin/env python3
"""Cross-version SD8887 public binary differential; hashes and statistics only.

This is firmware-byte source analysis, not proof of the stock Linksys firmware,
an executable ISA, an entry point, or a Bluetooth/WLAN behavior.
"""
import collections
import difflib
import hashlib
import json
import math
import os
from pathlib import Path
import sys
from urllib.request import Request, urlopen

VERSIONS = (
    ("15.68.7.p189", "78d2b16af093783d40f0b8990d5d9ede8c3281d3"),
    ("15.68.1.p71", "5e523f5cd672d8fae7cdbb147d0b1fb31119414d"),
    ("15.68.7.p5", "3f82fcb36865850b733084e0c166bec99cf624a6"),
)
MAX_FIRMWARE_SIZE=2_000_000
BLOCK=4096

def digest(x):
    return hashlib.sha256(x).hexdigest()

def fetch(ref):
    url=f"https://raw.githubusercontent.com/NXP/mwifiex-firmware/{ref}/mrvl/sd8887_uapsta.bin"
    req=Request(url,headers={"User-Agent":"CRE-WRT-R08-public-static-differential/1"})
    with urlopen(req,timeout=45) as f:
        x=f.read(MAX_FIRMWARE_SIZE+1)
    if not 1024<len(x)<=MAX_FIRMWARE_SIZE:
        raise ValueError("firmware source size violates limit")
    return url,x

def chunks(data):
    # Only complete blocks: do not count coincidental truncated tails as identity.
    return [digest(data[i:i+BLOCK]) for i in range(0,len(data)-BLOCK+1,BLOCK)]

def stats(data):
    # Entropy is a descriptive statistic, not evidence of encryption or compression.
    hist=collections.Counter(data)
    entropy=-sum((n/len(data))*math.log2(n/len(data)) for n in hist.values())
    windows=[]
    for i in range(0,len(data),BLOCK):
        part=data[i:i+BLOCK]
        if part:
            c=collections.Counter(part)
            windows.append(-sum((n/len(part))*math.log2(n/len(part)) for n in c.values()))
    return {"length":len(data),"sha256":digest(data),
            "distinct_byte_values":len(hist),"whole_file_entropy_bits_per_byte":round(entropy,5),
            "block_entropy_min_max": [round(min(windows),4),round(max(windows),4)],
            "full_blocks":len(chunks(data))}

def compare(left,right):
    a,b=left,right
    aligned=sum(x==y for x,y in zip(a,b))
    prefix=0
    for x,y in zip(a,b):
        if x!=y:break
        prefix+=1
    suffix=0
    for x,y in zip(reversed(a),reversed(b)):
        if x!=y:break
        suffix+=1
    aa,bb=chunks(a),chunks(b)
    match=difflib.SequenceMatcher(None,aa,bb,autojunk=False)
    seq=match.find_longest_match(0,len(aa),0,len(bb))
    common_blocks=sum((collections.Counter(aa)&collections.Counter(bb)).values())
    return {"left_size":len(a),"right_size":len(b),
            "aligned_equal_bytes":aligned,"aligned_overlap_bytes":min(len(a),len(b)),
            "common_prefix_bytes":prefix,"common_suffix_bytes":suffix,
            "shared_4k_blocks_any_alignment":common_blocks,
            "longest_shared_block_run":{"bytes":seq.size*BLOCK,
                "left_offset":seq.a*BLOCK,"right_offset":seq.b*BLOCK},
            "interpretation":"Only exact-byte source comparison; no ISA/function/layout inferred"}

def main():
    folder=Path(os.getenv("CRE_RADIO_EVIDENCE","/tmp/cre-wrt-r08-radio"))
    folder.mkdir(parents=True,exist_ok=True)
    output={"schema":"cre-wrt-88w8887-source-differential-r08-v1",
            "source":"NXP/mwifiex-firmware pinned git commits",
            "claim_ceiling":"PUBLIC_VARIANT_BYTE_DIFFERENTIAL_ONLY",
            "stock_wrt_blob_identified":False,"isa_identified":False,
            "host_firmware_runtime_connected":False,"physical_device_used":False,
            "samples":[],"comparisons":[],"verdict":"NOT_RUN"}
    try:
        blobs=[]
        for label,ref in VERSIONS:
            url,b=fetch(ref)
            meta=stats(b)
            # Single-bit flip falsifier: even a minimal mutation changes identity.
            changed=bytearray(b); changed[-1]^=1
            if digest(changed)==meta["sha256"]:
                raise AssertionError("negative bit-flip control failed")
            meta.update({"version_label":label,"pinned_commit":ref,"source_url":url,
                         "negative_control":"LAST_BYTE_BIT_FLIP_DETECTED"})
            output["samples"].append(meta)
            blobs.append(b)
        for i in range(len(blobs)):
            for j in range(i+1,len(blobs)):
                result=compare(blobs[i],blobs[j])
                result["left"]=VERSIONS[i][0]
                result["right"]=VERSIONS[j][0]
                output["comparisons"].append(result)
        output["verdict"]="PASS_PUBLIC_BYTE_DIFFERENTIAL_ONLY"
    except Exception as exc:
        output["verdict"]="BLOCKED"
        output["error"]={"type":type(exc).__name__,"detail":str(exc)[:300]}
    (folder/"sd8887-diff.json").write_text(json.dumps(output,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":output["verdict"],
                      "samples":[{"v":x["version_label"],"size":x["length"]} for x in output["samples"]],
                      "pair_count":len(output["comparisons"]),"error":output.get("error")}))
    return 0 if output["verdict"]=="PASS_PUBLIC_BYTE_DIFFERENTIAL_ONLY" else 1
if __name__=="__main__":
    sys.exit(main())
