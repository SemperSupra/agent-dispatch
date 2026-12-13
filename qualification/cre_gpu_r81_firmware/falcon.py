#!/usr/bin/env python3
"""Build a pinned open Falcon disassembler and check original raw MOV/RET witnesses.
No vendor microcode, hardware, cryptographic path, or firmware execution.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tarfile

REV="f102b82381f3f11cee113d16374c87091db039d9"
PIN="fed49495308b034c6a72893e3a472d6b98b7eb2ffd0b5738c26014d560b96ccc"
def need(ok,message):
    if not ok: raise ValueError(message)
def blob(b): return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def sha(b): return hashlib.sha256(b).hexdigest()

def decode_original(raw):
    # Independent bounded decoder of only the four documented FUC5
    # MOV immediate forms, not a general Falcon ISA decoder.
    need(raw,"empty")
    width={0x00:1,0x40:2,0x80:3,0xd0:4}.get(raw[0]&0xf0)
    need(width is not None and len(raw)==width+1,"unsupported or truncated word")
    val=int.from_bytes(raw[1:],"little",signed=width<4)
    return raw[0]&15,val

def refuse(fn):
    try: fn()
    except ValueError: return True
    raise ValueError("invalid input accepted")

def main(root):
    root=pathlib.Path(root).resolve();root.mkdir(parents=True,exist_ok=False)
    archive=root/"envytools.tar.gz"
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",f"https://codeload.github.com/envytools/envytools/tar.gz/{REV}","-o",str(archive)],check=True)
    need(sha(archive.read_bytes())==PIN,"archive pin")
    with tarfile.open(archive) as z: z.extractall(root,filter="data")
    tree=root/("envytools-"+REV)
    need(blob((tree/"envydis/falcon.c").read_bytes())=="e0115b7ab9439f8ef894166e64860254c68f38f1","Falcon source pin")
    need(blob((tree/"docs/hw/falcon/isa.rst").read_bytes())=="9e84d1947d8caced8881e59371237fc1df2f7c55","Falcon ISA source pin")
    exe=root/"envydis"
    sources=sorted(p for p in (tree/"envydis").glob("*.c") if p.name!="envyas.c")
    sources+=sorted((tree/"util").glob("*.c"))
    sources += [tree/"easm"/name for name in ("easm.c","easm_print.c","easm_xfrm.c")]
    subprocess.run(["gcc","-O2","-ffunction-sections","-fdata-sections","-Wl,--gc-sections","-I",str(tree/"include"),*map(str,sources),"-o",str(exe)],check=True,timeout=120)
    observations=[]
    def dis(raw,variant):
        path=root/"original.bin";path.write_bytes(raw)
        return subprocess.check_output([str(exe),"-m","falcon","-V",variant,"-i","-n",str(path)],text=True,timeout=5)
    positive=[]
    for high,width in ((0x00,1),(0x40,2),(0x80,3),(0xd0,4)):
        for register in (0,1,7,15):
            for value in (1,17,((1<<(8*width-1))-1)):
                raw=bytes([high|register])+value.to_bytes(width,"little")
                need(decode_original(raw)==(register,value),"independent decoder")
                output=dis(raw,"fuc5")
                m=re.search(r"\bmov\s+\$r(\d+)\s+(0x[0-9a-fA-F]+|\d+)\b",output)
                need(m and int(m[1])==register and int(m[2],0)==value,"Falcon disassembly mismatch: "+raw.hex()+" "+repr(output))
                observations.append({"bytes":raw.hex(),"variant":"fuc5","register":register,"immediate":value,"decoded":output.strip()})
                positive.append(raw)
    # RET is separate: no execution or stack behavior is claimed.
    terminal=dis(b"\xf8\x00","fuc5")
    need(re.search(r"\bret\b",terminal),"RET witness")
    variant_witness=positive[0]
    older=dis(variant_witness,"fuc3")
    need(not re.search(r"\bmov\s+\$r0\s+(?:0x1|1)\b",older),"variant separation")
    truncations=sum(refuse(lambda r=r:decode_original(r[:-1])) for r in positive)
    negatives={"empty":refuse(lambda:decode_original(b"")),"unsupported":refuse(lambda:decode_original(b"\xf8\x00")),
               "trailing":refuse(lambda:decode_original(positive[0]+b"\0"))}
    need(all(negatives.values()) and truncations==len(positive),"negatives")
    out={"classification":"PASS","scope":"source-built open Falcon disassembler, synthetic FUC5 MOV/RET only",
         "source_revision":REV,"source_archive_sha256":PIN,"decoder_sha256":sha(exe.read_bytes()),
         "mov_witnesses":len(observations),"ret_witness":terminal.strip(),
         "variant_control":{"bytes":variant_witness.hex(),"fuc3_output":older.strip(),"fuc5_output":observations[0]["decoded"]},
         "truncation_refusals_by_independent_subset_parser":truncations,"negative_controls":negatives,
         "actual_gm20b_falcon_variant":"UNKNOWN","vendor_blob_bytes":0,"firmware_executed":False,
         "observations":observations}
    (root/"result.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    print("R81_FALCON",json.dumps({k:v for k,v in out.items() if k!="observations"},sort_keys=True))

if __name__=="__main__":main(sys.argv[1])
