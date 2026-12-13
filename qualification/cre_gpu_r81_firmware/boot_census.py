#!/usr/bin/env python3
"""Read-only static AArch64 call-target census of exact public source-built firmware.
Raw scan uses only byte values, proven load addresses and executable section ranges.
ELF symbols are held out until scoring; neither instruction retirement nor general
function recovery is inferred. No hardware or original restricted firmware.
"""
import hashlib
import io
import json
import pathlib
import re
import struct
import subprocess
import sys
import zipfile

PINS = {
 "nano": (2856163,"e9469c967408c41305b15e99a426bb80cb2e2bf897a387d97a28048105208b62",
          "nano/u-boot.bin","nano/u-boot.elf","nano/verdict.json",
          "ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1",
          "f265fb8db3a70d9e601b9ad9e02dce1519417f5944288f19c6166026b9e61f44",
          "5508406582f6f7120dce0c4b3059819a41788db2",0x80080000,8),
 "tfa-v27": (301829,"9e5a08c61b4d4349ba6b8808bad58a98d5cfca4e211ddb3cf3875e2d71f22703",
          "payload/bl31.bin","payload/bl31.elf","receipt.json",
          "f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe",
          "2ac5cb3eadde0688c1f60ed08631208c0f3a0782d2e41583f5a12a52c7ce8b86",
          "35f4c7295bafeb32c8bcbdfb6a3f2e74a57e732b",0xff800000,15),
 "tfa-v28": (294505,"910abada6d37d567a314ff53a08a961947e65cad7d8ed58bf877be95c9318b8e",
          "payload/bl31.bin","payload/bl31.elf","receipt.json",
          "8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3",
          "14a6c80469175f76c4ed4ec4bd01cedde316014cbabfab2d5c78b5d4bceac624",
          "9881bb93a3bc0a3ea37e9f093e09ab4b360a9e48",0xff800000,15),
}
def need(ok,message):
    if not ok: raise ValueError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def bounded(raw,offset,n):
    need(0<=offset<=len(raw) and 0<=n<=len(raw)-offset,"ELF extent")
    return raw[offset:offset+n]
def load_archive(path,key):
    size,digest,bn,en,rn,bhash,ehash,rev,base,count=PINS[key]
    raw=path.read_bytes()
    need(len(raw)==size and sha(raw)==digest,"archive identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        need(len(names)==len(set(names))==count and {bn,en,rn}<=set(names),"member set")
        need(sum(i.file_size for i in z.infolist())<16*1024*1024 and z.testzip() is None,"archive extent/CRC")
        b,e,r=z.read(bn),z.read(en),json.loads(z.read(rn))
    need(sha(b)==bhash and sha(e)==ehash,"binary and ELF identity")
    need(r.get("source_revision",r.get("source_commit"))==rev,"source receipt")
    need(r.get("physical_jetson_qualified",r.get("physical_jetson_boot_qualified")) is False,"physical scope")
    need(r.get("stock_nvidia_tos",r.get("original_nvidia_boot_firmware_recovered")) is False,"stock scope")
    return b,e,base
def ranges(e,b,base):
    need(len(e)>=64,"ELF header")
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",e)
    need(h[0][:7]==b"\x7fELF\x02\x01\x01" and h[1]==2 and h[2]==183 and h[3]==1,"AArch64 ELF64 LE EXEC")
    need(h[4]==base and h[8:10]==(64,56) and h[11]==64 and 0<h[10]<=128 and 0<h[12]<=512 and h[13]<h[12],"header shape")
    ph=bounded(e,h[5],h[10]*56)
    sh=bounded(e,h[6],h[12]*64)
    loads=[x for x in struct.iter_unpack("<IIQQQQQQ",ph) if x[0]==1]
    need(len(loads)==1 and loads[0][3]==loads[0][4]==base,"fixed load mapping")
    need(loads[0][5]<=loads[0][6],"file/memory extents")
    sections=list(struct.iter_unpack("<IIQQQQIIQQ",sh))
    names=bounded(e,sections[h[13]][4],sections[h[13]][5])
    result=[]
    for index,x in enumerate(sections):
        if not (x[2]&4): continue
        need(x[1]==1 and x[2]&2 and x[5]>0 and x[3]%4==0 and x[5]%4==0,"executable section shape")
        need(x[0]<len(names) and b"\0" in names[x[0]:],"section name")
        name=names[x[0]:].split(b"\0",1)[0].decode("ascii")
        code=bounded(b,x[3]-base,x[5])
        need(code==bounded(e,x[4],x[5]),"raw versus ELF executable bytes")
        need(x[4]==loads[0][2]+x[3]-base,"section load offset")
        result.append((index,name,x[3],code))
    need(bool(result),"no executable ranges")
    return result
def scan(raw,start):
    need(len(raw)%4==0 and start%4==0,"word alignment")
    sites={}
    for i,(w,) in enumerate(struct.iter_unpack("<I",raw)):
        if w&0xfc000000==0x94000000:
            imm=w&0x03ffffff
            if imm&0x02000000: imm-=0x04000000
            pc=start+i*4
            sites[pc]=pc+4*imm
    return sites
def independent_disassembly(raw,start,path):
    path.write_bytes(raw)
    out=subprocess.check_output(["aarch64-linux-gnu-objdump","-D","-b","binary","-m","aarch64",
                  "--adjust-vma="+hex(start),str(path)],text=True,timeout=60)
    pairs={}
    for l in out.splitlines():
        m=re.match(r"\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+bl\s+(?:0x)?([0-9a-f]+)(?:\s|$)",l)
        if m:
            pc,target=map(lambda x:int(x,16),m.groups())
            need(pc not in pairs,"duplicate disassembled site")
            pairs[pc]=target
    return pairs
def symbols(e,path,segments):
    path.write_bytes(e)
    out=subprocess.check_output(["readelf","-sW",str(path)],text=True,timeout=30)
    starts=set(); count=0
    for l in out.splitlines():
        parts=l.split()
        if len(parts)<8 or not parts[0].endswith(":") or parts[3]!="FUNC" or not parts[6].isdigit(): continue
        value=int(parts[1],16); idx=int(parts[6])
        if any(idx==i and addr<=value<addr+len(raw) for i,_,addr,raw in segments):
            starts.add(value); count+=1
    need(count>0 and starts,"ELF function ground truth")
    return starts,count
def refuses(fn):
    try: fn()
    except (ValueError,struct.error): return True
    raise ValueError("negative accepted")
def main(root,paths):
    root.mkdir(exist_ok=False,parents=True)
    records=[]
    for key,path in zip(PINS,paths,strict=True):
        b,e,base=load_archive(path,key)
        segs=ranges(e,b,base)
        raw_sites={}; dis_sites={}; sec=[]
        for i,name,addr,raw in segs:
            a=scan(raw,addr)
            d=independent_disassembly(raw,addr,root/"scratch.bin")
            need(a==d,"raw decoder versus independent objdump")
            need(not set(a)&set(raw_sites),"overlap")
            raw_sites.update(a);dis_sites.update(d)
            sec.append({"section":name,"address":hex(addr),"bytes":len(raw),"sha256":sha(raw),"bl_sites":len(a)})
        # Scoring only after raw scan. Internal data, padding, aliases, indirect
        # calls and symbol-less stubs limit interpretation of both metrics.
        starts,count=symbols(e,root/"scratch.elf",segs)
        targets=set(raw_sites.values())
        internal={t for t in targets if any(a<=t<a+len(raw) for _,_,a,raw in segs)}
        matched=internal&starts
        need(len(matched)>0,"no source-symbol agreement")
        # Confirm chosen opcode, two signed displacement boundaries, and a
        # corruption of the actual executable bytes at a known matched site.
        pc=next(iter(raw_sites))
        altered=bytearray(b);altered[pc-base:pc-base+4]=struct.pack("<I",0xd503201f)
        controls={
          "changed_executable":refuses(lambda:ranges(e,bytes(altered),base)),
          "wrong_load_base":refuses(lambda:ranges(e,b,base+4)),
          "truncated_elf":refuses(lambda:ranges(e[:32],b,base)),
          "misaligned_raw":refuses(lambda:scan(b"\0",base)),
          "forward_backward":scan(struct.pack("<III",0x94000002,0x97ffffff,0xd503201f),base)=={base:base+8,base+4:base},
        }
        need(all(controls.values()),"control failed")
        result={"specimen":key,"source_revision":PINS[key][6],"raw_sha256":sha(b),"elf_sha256":sha(e),
                "entry":hex(base),"executable_sections":sec,"executable_bytes":sum(len(r) for _,_,_,r in segs),
                "linear_scan_bl_sites":len(raw_sites),"objdump_agrees_all_sites":raw_sites==dis_sites,
                "unique_direct_call_targets":len(targets),"internal_targets":len(internal),
                "defined_function_symbols_in_ranges":count,"unique_function_starts":len(starts),
                "internal_targets_matching_function_starts":len(matched),
                "unmatched_internal_targets":len(internal-matched),
                "function_starts_not_directly_targeted":len(starts-matched),
                "negative_controls":controls}
        records.append(result)
        print("R81_BOOT_SPECIMEN",json.dumps(result,sort_keys=True))
    for p in (root/"scratch.bin",root/"scratch.elf"): p.unlink()
    out={"classification":"PASS","scope":"static direct BL census over raw source-built firmware executable ranges",
         "specimens":records,"vendor_blob_bytes":0,"firmware_executed":False,
         "full_function_recovery":False,"physical_qualification":False,
         "limits":"ELF ranges/load base supplied; linear scan may decode embedded data; symbol-start agreement is not full function-recovery precision/recall; indirect calls and tail branches excluded"}
    (root/"result.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    print("R81_BOOT",json.dumps(out,sort_keys=True))
if __name__=="__main__":
    main(pathlib.Path(sys.argv[1]),[pathlib.Path(x) for x in sys.argv[2:]])
