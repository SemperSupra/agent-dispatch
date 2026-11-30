#!/usr/bin/env python3
"""Exact 32-byte rolling source anchors with independent byte verification.

The search is bounded and incomplete. A match is NOT a firmware function,
stock-firmware proof, instruction-set proof, or patch authorization.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.request import Request,urlopen

SOURCES=[
 ("p189","78d2b16af093783d40f0b8990d5d9ede8c3281d3",616840,
  "5ee2f2e654772044929729730ca2089f34005dfd7e70fe0dea9014b4514345f8"),
 ("p71","5e523f5cd672d8fae7cdbb147d0b1fb31119414d",695532,
  "0ad067059e5468638618802599bc95d4739f9902e07374de128188ee4031e813"),
 ("p5","3f82fcb36865850b733084e0c166bec99cf624a6",391772,
  "73c964cec3cd21884c42833cd2bacc47efb75038bbd8678d0170eb3c46b69801"),
]
K=32
MOD=(1<<64)-1
BASE=257
POW=pow(BASE,K-1,1<<64)
MAX_HITS=1200
MAX_EXTEND=8192

def rolling(source):
    if len(source)<K:
        return
    h=0
    for x in source[:K]:
        h=((h*BASE)+x)&MOD
    yield 0,h
    for i in range(1,len(source)-K+1):
        h=((h-source[i-1]*POW)*BASE+source[i+K-1])&MOD
        yield i,h

def anchor_index(blob):
    # Keep only rare anchors: abundant repeated padding would otherwise swamp
    # the execution budget while adding little reverse-engineering information.
    idx={}
    for i,h in rolling(blob):
        if i%2:continue
        sample=blob[i:i+K]
        if len(set(sample))<10:continue
        if h not in idx:
            idx[h]=[i]
        elif len(idx[h])<3:
            idx[h].append(i)
        else:
            idx[h]=[]
    return idx

def find_candidates(a,b):
    index=anchor_index(a)
    total_exact=0
    extensions=0
    spans={}
    for j,h in rolling(b):
        pos=index.get(h)
        if not pos:continue
        for i in pos:
            if a[i:i+K]!=b[j:j+K]:continue
            total_exact+=1
            if extensions>=MAX_HITS:continue
            # Non-exhaustive extension: repeatable scan order and strict caps.
            extensions+=1
            l=r=0
            while l<MAX_EXTEND and i-l>0 and j-l>0 and a[i-l-1]==b[j-l-1]:
                l+=1
            while r<MAX_EXTEND and i+K+r<len(a) and j+K+r<len(b) and a[i+K+r]==b[j+K+r]:
                r+=1
            sa,sb=i-l,j-l
            size=K+l+r
            key=(sa,sb,size)
            if key not in spans:
                spans[key]={"left_offset":sa,"right_offset":sb,"length":size,
                            "span_sha256":hashlib.sha256(a[sa:sa+size]).hexdigest()}
    top=sorted(spans.values(),key=lambda x:(-x["length"],x["left_offset"],x["right_offset"]))[:12]
    return {"searched_anchor_length":K,"index_stride":2,
            "rare_anchor_hash_count":sum(bool(x) for x in index.values()),
            "exact_anchor_hits":total_exact,"extensions_evaluated":extensions,
            "extension_limit":MAX_EXTEND,"extension_budget":MAX_HITS,
            "best_bounded_spans":top,
            "interpretation":"Shared exact bytes are candidate structural anchors; not disassembly/ISA or executable equivalence"}

def main():
    out=Path(os.getenv("CRE_RADIO_ANCHOR_OUT","/tmp/cre-wrt-r08-anchors"))
    out.mkdir(parents=True,exist_ok=True)
    result={"schema":"cre-wrt-sd8887-exact-anchor-r08-v1","scope":"PUBLIC_NXP_FIRMWARE_ONLY",
            "bounded_nonexhaustive":True,"wrt_stock_image_proven":False,
            "firmware_instruction_executed":False,"samples":[],"pairs":[],"verdict":"NOT_RUN"}
    try:
        data=[]
        for label,commit,length,expected in SOURCES:
            url=f"https://raw.githubusercontent.com/NXP/mwifiex-firmware/{commit}/mrvl/sd8887_uapsta.bin"
            with urlopen(Request(url,headers={"User-Agent":"CRE-WRT-R08-anchor/1"}),timeout=40) as resp:
                blob=resp.read(2_000_001)
            actual=hashlib.sha256(blob).hexdigest()
            if actual!=expected or len(blob)!=length:
                raise RuntimeError("pinned firmware identity mismatch "+label)
            result["samples"].append({"label":label,"commit":commit,"sha256":actual,"size":length})
            data.append(blob)
        for i in range(3):
            for j in range(i+1,3):
                findings=find_candidates(data[i],data[j])
                findings.update({"left":SOURCES[i][0],"right":SOURCES[j][0]})
                result["pairs"].append(findings)
        result["verdict"]="PASS_BOUNDED_ANCHOR_SEARCH_ONLY"
    except Exception as exc:
        result["verdict"]="BLOCKED"
        result["error"]={"type":type(exc).__name__,"detail":str(exc)[:300]}
    (out/"sd8887-anchors.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":result["verdict"],
                      "pairs":[{"left":r["left"],"right":r["right"],
                                "hits":r["exact_anchor_hits"],
                                "best":r["best_bounded_spans"][0]["length"] if r["best_bounded_spans"] else 0}
                               for r in result["pairs"]],
                      "error":result.get("error")}))
    return 0 if result["verdict"]=="PASS_BOUNDED_ANCHOR_SEARCH_ONLY" else 1
if __name__=="__main__":
    sys.exit(main())
