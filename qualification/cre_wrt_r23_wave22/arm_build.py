#!/usr/bin/env python3
"""Build a freestanding independently authored ARM function ELF and load only
its bounded RX segment. No vendor input included in the output.
"""
import hashlib
from pathlib import Path
import struct
import subprocess

BASE=0x10000
PAGE=4096

def require(ok,msg):
    if not ok:raise ValueError(msg)

def sha(b):return hashlib.sha256(b).hexdigest()

def verified_file(root,path,commit,blob):
    require(subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True,timeout=10).strip()==commit,"donor commit drift")
    p=Path(root)/path;raw=p.read_bytes()
    require(hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()==blob,"donor blob drift")
    return p

def build(out,entry,sources,extra=()):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    script=out/"link.ld"
    script.write_text("ENTRY("+entry+")\nPHDRS { code PT_LOAD FLAGS(5); }\nSECTIONS { . = 0x10000; .text : { KEEP(*(.text."+entry+")) *(.text*) *(.rodata*) } :code /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) } }\n")
    elf=out/(entry+".elf")
    cmd=["clang","--target=arm-none-eabi","-mcpu=cortex-a9","-marm","-mfloat-abi=soft","-O2",
         "-ffreestanding","-fno-builtin","-fno-stack-protector","-ffunction-sections","-fdata-sections",
         "-fuse-ld=lld","-nostdlib","-Wl,--build-id=none","-Wl,-T,"+str(script),
         *extra,*map(str,sources),"-o",str(elf)]
    subprocess.run(cmd,check=True,timeout=45)
    raw=elf.read_bytes()
    require(raw[:7]==b"\x7fELF\x01\x01\x01","not ELF32 LE")
    fields=struct.unpack_from("<HHIIIIIHHHHHH",raw,16)
    etype,machine,version,pc,phoff,_,_,_,phentsize,phnum,*_=fields
    require(etype==2 and machine==40 and version==1 and phentsize==32 and 0<phnum<=16,"ELF header")
    loads=[]
    for i in range(phnum):
        typ,off,vaddr,paddr,fs,ms,flags,align=struct.unpack_from("<8I",raw,phoff+i*phentsize)
        if typ!=1:continue
        require(vaddr==paddr and flags==5 and fs==ms and 0<fs<=65536 and off+fs<=len(raw),"unexpected load segment")
        loads.append((vaddr,raw[off:off+fs]))
    require(len(loads)==1 and loads[0][0]==BASE and BASE<=pc<BASE+len(loads[0][1]) and pc%4==0,"RX entry/segment")
    code=loads[0][1];binpath=out/(entry+".bin");binpath.write_bytes(code)
    return code,pc,{"source_sha256":[sha(Path(s).read_bytes()) for s in sources],
        "elf_sha256":sha(raw),"bin_sha256":sha(code),"elf_bytes":len(raw),"bin_bytes":len(code),
        "entry":hex(pc),"clang":subprocess.check_output(["clang","--version"],text=True,timeout=8).splitlines()[0],
        "lld":subprocess.check_output(["ld.lld","--version"],text=True,timeout=8).strip()}
