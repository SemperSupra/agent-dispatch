#!/usr/bin/env python3
"""Actual independent ELF construction and strict synthetic offline admission.

The executable and memory map are those of a known non-deployable fixture.
No vendor container, physical loader, MTD or device operation is involved.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC

DONOR=Path("donor-command/qualification/cre_wrt_r23_wave4")
START=Path("donor-start/qualification/cre_wrt_r23_wave6")
OUT=Path("out-elf-admission"); OUT.mkdir(exist_ok=True)
CODE,STATE,STACK,BUFFER=0x10000,0x20000,0x30000,0x40000
KNOWN="0c544f43fbe43e82e37fe434b79884a2de7a82d33882890b2bcaa6ac082fc010"
LINKER="""ENTRY(fixture_start)
PHDRS { executable PT_LOAD FLAGS(5); state PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x10000;
 .text : { *(.text.start) *(.text) } :executable
 . = 0x20000;
 .bss (NOLOAD) : { *(.bss*) } :state
 /DISCARD/ : { *(.note*) *(.ARM.attributes) }
}
"""
report={"schema":"rdte.independent-elf-admission/1",
        "claim_ceiling":"EXACT_INDEPENDENT_ELF_FIXTURE_ADMISSION_AND_OFFLINE_EXECUTION_ONLY",
        "vendor_loader_compatible":False,"actual_image_built":False,
        "firmware_replaced":False,"physical_device_accessed":False,
        "device_write":False,"release_admissible":False,"f4_accepted":False,
        "cases":[],"verdict":"NOT_RUN"}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cmd(args):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=60)

def build(d):
    ld=d/"fixture.ld";ld.write_text(LINKER)
    a,b,e,raw=d/"start.o",d/"query.o",d/"fixture.elf",d/"fixture.bin"
    for src,o in ((START/"startup.S",a),(DONOR/"version_query.S",b)):
        cmd(["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(o),str(src)])
    cmd(["arm-none-eabi-ld","-T",str(ld),"-o",str(e),str(a),str(b)])
    cmd(["arm-none-eabi-objcopy","-O","binary",str(e),str(raw)])
    assert sha(raw.read_bytes())==KNOWN
    syms={}
    for line in cmd(["arm-none-eabi-nm","-n",str(e)]).decode().splitlines():
        p=line.split()
        if len(p)==3 and p[2] in ("fixture_start","fixture_done","fixture_state"):
            syms[p[2]]=int(p[0],16)
    assert syms["fixture_start"]==CODE and syms["fixture_state"]==STATE
    readelf=cmd(["arm-none-eabi-readelf","-W","-h","-l",str(e)]).decode()
    assert "ARM" in readelf and readelf.count("LOAD")>=2
    return e.read_bytes(),syms["fixture_done"]

def need(cond,reason):
    if not cond: raise ValueError(reason)

def inspect(data):
    need(52<=len(data)<=1024*1024,"FILE_BOUNDS")
    need(data[:7]==b"\x7fELF\x01\x01\x01","ELF_IDENTITY")
    etype,machine,version,entry,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr=struct.unpack_from("<HHIIIIIHHHHHH",data,16)
    need((etype,machine,version,ehsize,phsize,phnum)==(2,40,1,52,32,2),"HEADER_POLICY")
    need(entry==CODE,"ENTRY_POLICY")
    need(phoff>=ehsize and phoff+phsize*phnum<=len(data),"PROGRAM_TABLE_BOUNDS")
    segs=[]
    for i in range(phnum):
        typ,off,va,pa,fs,ms,perm,align=struct.unpack_from("<IIIIIIII",data,phoff+i*phsize)
        need(typ==1 and va==pa,"LOAD_POLICY")
        need(align>0 and align<=65536 and align&(align-1)==0 and va%align==off%align,"ALIGNMENT")
        need(fs<=ms and ms>0 and off+fs<=len(data) and va+ms<=2**32,"SEGMENT_BOUNDS")
        need(perm in (5,6),"PERMISSION_POLICY")
        segs.append((va,off,fs,ms,perm))
    need(len({s[0] for s in segs})==2,"DUPLICATE_SEGMENT")
    segs.sort()
    need(segs[0][0]+segs[0][3]<=segs[1][0],"OVERLAP")
    c,s=segs
    need((c[0],c[2],c[3],c[4])==(CODE,264,264,5),"CODE_REGION")
    need((s[0],s[2],s[3],s[4])==(STATE,0,16,6),"STATE_REGION")
    need(sha(data[c[1]:c[1]+c[2]])==KNOWN,"CODE_DIGEST")
    return segs

def execute(data,segs,done):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    for va,off,fs,ms,perm in segs:
        u.mem_map(va,4096)
        if fs:u.mem_write(va,data[off:off+fs])
        u.mem_protect(va,4096,UC_PROT_READ|UC_PROT_EXEC if perm==5 else UC_PROT_READ|UC_PROT_WRITE)
    assert bytes(u.mem_read(STATE,16))==bytes(16)
    for addr in (STACK,BUFFER):
        u.mem_map(addr,4096,UC_PROT_READ|UC_PROT_WRITE)
    request=struct.pack("<HHHHB",0x97,137,123,0,0)+bytes(128)
    u.mem_write(BUFFER,request)
    u.reg_write(UC_ARM_REG_R0,BUFFER);u.reg_write(UC_ARM_REG_R1,137)
    u.emu_start(CODE,done,timeout=500000,count=1500)
    assert u.reg_read(UC_ARM_REG_PC)==done
    assert bytes(u.mem_read(STATE,16))==struct.pack("<IIII",1,0,0,0)
    expected=struct.pack("<HHHHB",0x8097,137,123,0,0)+b"RDTE-EXPERIMENTAL-0.1".ljust(128,b"\0")
    assert bytes(u.mem_read(BUFFER,137))==expected

def patched(data,off,fmt,value):
    a=bytearray(data);struct.pack_into(fmt,a,off,value);return bytes(a)

def main():
    assert __version__=="2.1.4"
    assert cmd(["git","-C","donor-command","rev-parse","HEAD"]).decode().strip()=="0c74d6cf812625f0b961f5fa87189d672ae37d03"
    assert cmd(["git","-C","donor-start","rev-parse","HEAD"]).decode().strip()=="5e13176afc7c7f714d1286d26b20680550ac840f"
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        x,done=build(Path(a));y,other=build(Path(b))
    assert x==y and done==other
    segs=inspect(x)
    execute(x,segs,done)
    report.update({"elf_sha256":sha(x),"elf_size":len(x),"reproducible_elf":True,
                   "fixture_code_sha256":KNOWN,"segment_count":len(segs),
                   "load_segments":[{"address":hex(v),"file_size":fs,"memory_size":ms,"flags":p} for v,o,fs,ms,p in segs]})
    report["cases"].append({"case":"actual_source_built_elf_load_and_diagnostic","outcome":"COMPLETE"})
    ph=struct.unpack_from("<I",x,28)[0]
    code=next(s for s in segs if s[0]==CODE)
    # Mutations are made only to a synthetic fixture in memory; none executes.
    controls=[("bad_magic",patched(x,0,"<B",0),"ELF_IDENTITY"),
              ("wrong_machine",patched(x,18,"<H",62),"HEADER_POLICY"),
              ("wrong_entry",patched(x,24,"<I",STATE),"ENTRY_POLICY"),
              ("truncated_header",x[:32],"FILE_BOUNDS"),
              ("bad_program_table",patched(x,28,"<I",len(x)-1),"PROGRAM_TABLE_BOUNDS"),
              ("extra_segment_count",patched(x,44,"<H",3),"HEADER_POLICY"),
              ("unknown_segment_kind",patched(x,ph,"<I",2),"LOAD_POLICY"),
              ("writable_executable",patched(x,ph+24,"<I",7),"PERMISSION_POLICY"),
              ("bad_alignment",patched(x,ph+28,"<I",3),"ALIGNMENT"),
              ("oversized_file_region",patched(x,ph+16,"<I",0xffffffff),"SEGMENT_BOUNDS"),
              ("unexpected_code_size",patched(x,ph+20,"<I",265),"CODE_REGION"),
              ("code_digest_changed",patched(x,code[1],"<B",x[code[1]]^1),"CODE_DIGEST")]
    for name,bad,reason in controls:
        try: inspect(bad)
        except ValueError as ex:
            assert str(ex)==reason,(name,str(ex),reason)
            report["cases"].append({"case":name,"outcome":"REFUSED","reason":reason})
        else: raise AssertionError("incorrect admission: "+name)
    assert len(report["cases"])==13
    report["verdict"]="PASS_INDEPENDENT_ELF_ADMISSION_AND_OFFLINE_EXECUTION"
try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
