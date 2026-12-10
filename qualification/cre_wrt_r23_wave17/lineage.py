#!/usr/bin/env python3
"""Independent public firmware lineage comparison; derived addresses/digests only.
No firmware bytes retained, no execution, no assumed ROM mapping.
"""
import hashlib
import json
import struct
from pathlib import Path
from urllib.request import Request, urlopen

SOURCES = [
 ("9.3.2.12","db97edf20fadea2617805006f5230665fadc6a8c","19665d4c516bca0a46d7a139f1c1ed9c65d4db8b"),
 ("9.3.2.6","11896425a9fe6d576b52864d8d0945656db3d551","d0f96bb7d323ca1e17c58d94ae31041d93b3935b"),
 ("9.3.2.5","2e5d650821fa91a98b451bcf1d2180365ec4f220","dc1e11f99ce81c049025559c189412aeb781aef5"),
 ("9.3.2.4","5955f5ea40a51f9ed4c6a85b4b94cfece1b4f716","4968fd533b41286b05f8719cec8427b79964830e"),
 ("9.3.2.2","b04d5599f7cc3e7b287c6304f6da8724ccb37aaf","7ab3fa917af93b16fd7225f92c9f6a85a6eeab2f"),
 ("9.3.2.1","05b3e03c3183fabc408e7f85d89bc13985397552","780509c1358f8a699c3ca3a10701aff38e420170"),
 ("9.3.0.8","e119077b68d64e368cb9cc46bd364308db4289dc","7e4b3da2826cd918234c96ff8ec6fe72f3ba07c9"),
 ("7.8.0.4","0aaa391b2042080410f4299889c0c6adecd6fe65","021d067ade42727ffc3d135c8b8a60390cd67f71"),
]
BASE_SHA="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
LOW_SHA="37d055e27434e195b05ddce03f0b6977a796658be2ae343e063d0e107957d972"
TARGET=0xffff4c58

def require(x,m):
    if not x: raise ValueError(m)

def sha(b): return hashlib.sha256(b).hexdigest()

def acquire(commit,blob):
    url=f"https://raw.githubusercontent.com/kaloz/mwlwifi/{commit}/bin/firmware/88W8964.bin"
    with urlopen(Request(url,headers={"User-Agent":"offline-lineage-qualification/1"}),timeout=25) as f:
        data=f.read(2_000_001)
    require(0<len(data)<=2_000_000,"size budget")
    require(hashlib.sha1(("blob "+str(len(data))+"\0").encode()+data).hexdigest()==blob,"git blob identity")
    return data

def parse(data):
    pos=0; records=0; ranges=[]; terminal=False
    while pos+16<=len(data):
        kind,a,size,_=struct.unpack_from("<IIII",data,pos); records+=1
        require(records<=5000,"record budget")
        if kind==4:
            require(size==0 and pos+16==len(data),"terminal shape")
            terminal=True; pos+=16; break
        if kind==6:
            require(size==0,"split shape"); pos+=16; continue
        require(kind==1 and size>=4 and pos+16+size<=len(data),"record shape")
        b=data[pos+16:pos+12+size]; end=a+len(b)
        require(b and end<=1<<32,"range")
        if ranges and a==ranges[-1][1]:
            ranges[-1][1]=end; ranges[-1][2].extend(b)
        else: ranges.append([a,end,bytearray(b)])
        pos+=16+size
    require(terminal and pos==len(data),"stream incomplete")
    ordered=sorted(ranges,key=lambda r:r[0])
    require(all(x[1]<=y[0] for x,y in zip(ordered,ordered[1:])),"overlapping ranges")
    require(ordered and ordered[0][0]==0,"no low image")
    return records,ordered

def aligned_matches(code,pattern):
    return [i for i in range(0,len(code)-len(pattern)+1,4) if code[i:i+len(pattern)]==pattern]

def word(code,a): return struct.unpack_from("<I",code,a)[0]

def branch(w,pc):
    imm=w&0xffffff
    if imm&0x800000: imm-=1<<24
    return (pc+8+4*imm+(2*((w>>24)&1) if w>>25==0x7d else 0))&0xffffffff

def classify(code,ranges,anchor,wrapper):
    found=[]
    for entry in aligned_matches(code,anchor):
        pc=entry+0x48
        if pc+4>len(code): continue
        w=word(code,pc)
        dest=branch(w,pc) if w>>25==0x7d else None
        callers=[hex(a) for a in aligned_matches(code,wrapper)
          if a+28<=len(code) and word(code,a+24)>>24==0xeb and branch(word(code,a+24),a+24)==entry]
        found.append({"entry":hex(entry),"branch_pc":hex(pc),"thumb_target":hex(dest) if dest is not None else None,
            "target_in_download_ranges":dest is not None and any(lo<=dest and dest+2<=hi for lo,hi,_ in ranges),
            "matching_wrapper_callers":callers})
    return found

def main():
    report={"schema":"rdte.w8964.lineage-external-call/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"STATIC_ANCHOR_AND_BRANCH_TARGET_ONLY","resident_rom_identity_proven":False,
      "native_execution":False,"physical_access":False,"full_cre":False}
    try:
        # Independent arithmetic and alignment checks before original input.
        require(branch(0xeb000000,0x100)==0x108,"BL control")
        require(branch(0xfaffffff,0)==4,"negative BLX control")
        require(branch(0xfb000000,0x100)==0x10a,"BLX H-bit control")
        for i,(label,commit,blob) in enumerate(SOURCES):
            data=acquire(commit,blob); n,rs=parse(data); code=bytes(rs[0][2])
            if i==0:
                require(sha(data)==BASE_SHA and sha(code)==LOW_SHA,"baseline digest")
                # Derive exact anchor at runtime; do not publish original instruction bytes.
                anchor=code[0x2254:0x2278]; wrapper=code[0x23a8:0x23b0]
            m=classify(code,rs,anchor,wrapper)
            if i<4:
                require(len(m)==1 and m[0]["thumb_target"]==hex(TARGET) and not m[0]["target_in_download_ranges"]
                    and len(m[0]["matching_wrapper_callers"])==2,"prior differential witness not reproduced")
            report["cases"].append({"version_label":label,"source_commit":commit,"git_blob":blob,
              "firmware_sha256":sha(data),"record_count":n,"size":len(data),
              "load_ranges":[[hex(a),hex(b)] for a,b,_ in rs],"matches":m})
        require(len({x["firmware_sha256"] for x in report["cases"]})==len(SOURCES),"duplicate image")
        report["exact_anchor_cases"]=sum(len(x["matches"])==1 for x in report["cases"])
        report["matching_unmapped_target_cases"]=sum(len(x["matches"])==1 and x["matches"][0]["thumb_target"]==hex(TARGET)
            and not x["matches"][0]["target_in_download_ranges"] for x in report["cases"])
        report["verdict"]="PASS_PINNED_LINEAGE_STATIC_COMPARISON"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-w8964-lineage");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__": raise SystemExit(main())
