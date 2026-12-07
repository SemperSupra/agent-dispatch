#!/usr/bin/env python3
"""Build a freestanding independently authored ARM lifecycle fixture and execute offline."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_WRITE_UNMAPPED,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_SP,UC_ARM_REG_PC

HERE=Path(__file__).parent
DONOR=Path("donor-command/qualification/cre_wrt_r23_wave4")
OUT=Path("out-lifecycle")
OUT.mkdir(exist_ok=True)
CODE,STATE,STACK,BUFFER=0x10000,0x20000,0x30000,0x40000
LINKER="""ENTRY(fixture_start)
SECTIONS {
 . = 0x10000;
 .text : { *(.text.start) *(.text) }
 . = 0x20000;
 .bss (NOLOAD) : { *(.bss*) }
 /DISCARD/ : { *(.note*) *(.ARM.attributes) }
}
"""
VERSION=b"RDTE-EXPERIMENTAL-0.1"
report={"schema":"rdte.independent-arm-lifecycle/1",
        "claim_ceiling":"FREESTANDING_OFFLINE_STARTUP_AND_DIAGNOSTIC_FIXTURE_ONLY",
        "radio_loader_compatible":False,"original_firmware_executed":False,
        "native_driver_executed":False,"firmware_replaced":False,
        "physical_device_or_rf":False,"f4_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def run(cmd):
    return subprocess.check_output(cmd,stderr=subprocess.STDOUT,timeout=45)

def build(folder):
    d=Path(folder)
    linker=d/"fixture.ld"
    linker.write_text(LINKER)
    a,b,elf,binary=d/"startup.o",d/"query.o",d/"fixture.elf",d/"fixture.bin"
    for src,obj in ((HERE/"startup.S",a),(DONOR/"version_query.S",b)):
        run(["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(obj),str(src)])
    run(["arm-none-eabi-ld","-T",str(linker),"-o",str(elf),str(a),str(b)])
    run(["arm-none-eabi-objcopy","-O","binary",str(elf),str(binary)])
    syms={}
    for line in run(["arm-none-eabi-nm","-n",str(elf)]).decode().splitlines():
        p=line.split()
        if len(p)==3 and p[2] in ("fixture_start","fixture_done","fixture_state","cre_version_query"):
            syms[p[2]]=int(p[0],16)
    assert set(syms)=={"fixture_start","fixture_done","fixture_state","cre_version_query"}
    assert syms["fixture_start"]==CODE and syms["fixture_state"]==STATE
    blob=binary.read_bytes()
    assert CODE<=syms["fixture_done"]<CODE+len(blob) and 0<len(blob)<4096
    return blob,syms

def request(seq,selector=0):
    return struct.pack("<HHHHB",0x97,137,seq,0,selector)+bytes([255])*128

def trial(code,syms,seq,selector,actual_size,seed,with_stack=True,with_state=True):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(CODE,4096)
    u.mem_write(CODE,code)
    u.mem_protect(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
    if with_state:
        u.mem_map(STATE,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(STATE,bytes([seed])*4096)
    if with_stack:
        u.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(BUFFER,4096,UC_PROT_READ|UC_PROT_WRITE)
    q=request(seq,selector);off=17;p=BUFFER+off
    u.mem_write(BUFFER,b"\xa5"*4096);u.mem_write(p,q)
    before=bytes(u.mem_read(BUFFER,4096))
    faults=[];writes=[]
    def write(uc,access,addr,n,value,user):
        writes.append((addr,n))
    def fault(uc,access,addr,n,value,user):
        faults.append({"address":hex(addr),"width":n})
        return False
    u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED,fault)
    u.reg_write(UC_ARM_REG_R0,p)
    u.reg_write(UC_ARM_REG_R1,actual_size)
    err=None
    try:
        u.emu_start(CODE,syms["fixture_done"],timeout=500000,count=1500)
    except UcError as ex:
        err=type(ex).__name__
    after=bytes(u.mem_read(BUFFER,4096))
    assert before[:off]==after[:off] and before[off+137:]==after[off+137:]
    complete=u.reg_read(UC_ARM_REG_PC)==syms["fixture_done"] and err is None
    if not with_stack or not with_state:
        assert not complete and err=="UcError" and len(faults)==1 and before==after
        return {"outcome":"MISSING_MEMORY_STOP","first_fault":faults[0],"buffer_unchanged":True}
    assert complete and not faults and u.reg_read(UC_ARM_REG_SP)==STACK+4096
    state=bytes(u.mem_read(STATE,16))
    accepted=selector==0 and actual_size==137
    status=0 if accepted else 0xffffffff
    assert state==struct.pack("<IIII",1,status,0,0)
    assert bytes(u.mem_read(STATE+16,4080))==bytes([seed])*4080
    assert all((STATE<=addr and addr+n<=STATE+16) or (STACK<=addr and addr+n<=STACK+4096) or (p<=addr and addr+n<=p+137) for addr,n in writes)
    if accepted:
        expected=bytearray(q);expected[1]=0x80;expected[9:]=VERSION+b"\0"*(128-len(VERSION))
        assert after[off:off+137]==bytes(expected)
    else:
        assert before==after and not any(p<=addr<p+137 for addr,n in writes)
    return {"outcome":"DIAGNOSTIC_COMPLETE" if accepted else "DIAGNOSTIC_REFUSED","state_initialized":True,"buffer_unchanged":before==after}

def main():
    assert __version__=="2.1.4"
    raw=(DONOR/"source_facts.json").read_bytes()
    assert sha(raw)=="53af70bba10a536829fe58f4459389a4cfdb97f6b7a30869f4bf183b885782aa"
    assert run(["git","-C","donor-command","rev-parse","HEAD"]).decode().strip()=="0c74d6cf812625f0b961f5fa87189d672ae37d03"
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        x,s=build(a);y,t=build(b)
    assert x==y and s==t
    report.update({"source_donor_commit":"0c74d6cf812625f0b961f5fa87189d672ae37d03","binary_sha256":sha(x),"binary_size":len(x),"reproducible_build":True})
    for seq in (0,1,65535):
        a=trial(x,s,seq,0,137,0x55)
        b=trial(x,s,seq,0,137,0xaa)
        assert a==b
        report["cases"].append({"case":"startup_query_repeat","sequence":seq,"replicates":2,**a})
    for selector,size in ((1,137),(0,136),(0,138)):
        report["cases"].append({"case":"unsupported_request","selector":selector,"size":size,**trial(x,s,7,selector,size,0x55)})
    for stack,state in ((False,True),(True,False)):
        report["cases"].append({"case":"missing_fixture_memory","stack":stack,"state":state,**trial(x,s,7,0,137,0x55,stack,state)})
    assert len(report["cases"])==8 and sum(c["outcome"]=="DIAGNOSTIC_COMPLETE" for c in report["cases"])==3
    report["verdict"]="PASS_INDEPENDENT_STARTUP_DIAGNOSTIC_LIFECYCLE"
try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:300]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
