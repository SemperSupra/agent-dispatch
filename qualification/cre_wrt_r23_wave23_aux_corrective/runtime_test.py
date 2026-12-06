#!/usr/bin/env python3
"""Execute a single independently linked startup/initializer/diagnostic fragment.
Test-fixture scratch geometry only; no target reset, SDIO or firmware-loader claim.
"""
import json
from pathlib import Path
import struct
import sys
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID,
    UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__)
from unicorn import arm_const as ac
W22="b21073ae9758e7775420340b7008f30b61ee6e81"
DIR=Path("historical-wave22/qualification/cre_wrt_r23_wave22")
sys.path.insert(0,str(DIR.resolve()))
from arm_build import build, verified_file, require,sha, BASE

ROOT=Path("historical-wave23/qualification/cre_wrt_r23_wave23")
W23="034d0611f959733e1194eb1c5facdb8f8e84cd0b"
OUT=Path("out-runtime")
SCRATCH=0x10000000
STACK=0x20000000
STOP=0x30000000
PAGE=4096
SP=STACK+0xf00
VERSION=b"RDTE-EXPERIMENTAL-0.1\0"

def execute(code,entry,seed,treatment):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(BASE,(len(code)+PAGE-1)&~(PAGE-1));u.mem_write(BASE,code)
    u.mem_protect(BASE,(len(code)+PAGE-1)&~(PAGE-1),UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(SCRATCH,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    before=bytearray((i*37+(i>>4)*13+seed)&255 for i in range(PAGE))
    packet=bytearray(struct.pack("<HHHH",0x97,137,0x1234,0)+bytes([0])+bytes([0xa5])*128)
    require(len(packet)==137,"request size")
    args=[SCRATCH,512,137]
    if treatment=="short_capacity":args[1]=511
    if treatment=="wrong_pointer":args[0]=0
    if treatment=="short_request":args[2]=136
    if treatment=="wrong_command":packet[0]=0x98
    if treatment=="wrong_selector":packet[8]=1
    if treatment=="nonzero_result":packet[6]=1
    before[128:265]=packet
    u.mem_write(SCRATCH,bytes(before))
    stack_before=bytes([0x5a])*PAGE;u.mem_write(STACK,stack_before)
    regs=[(seed+17*i)&0xffffffff for i in range(13)]
    for i,val in enumerate(regs):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),val)
    for i,val in enumerate(args):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),val)
    u.reg_write(ac.UC_ARM_REG_SP,STACK+0x100)
    u.reg_write(ac.UC_ARM_REG_LR,STOP)
    geometry=treatment not in ("short_capacity","wrong_pointer","short_request")
    success=treatment=="valid"
    faults=[];steps=0;writes=0
    def deny(uc,why):faults.append(why);uc.emu_stop()
    def on_code(uc,a,n,_):
        nonlocal steps
        steps+=1
        if not(BASE<=a and a+n<=BASE+len(code) and n==4):deny(uc,"code envelope")
    def access(which,uc,a,n):
        nonlocal writes
        if STACK+0x800<=a and a+n<=SP:return
        if which=="read" and BASE<=a and a+n<=BASE+len(code):return
        if geometry:
            off=a-SCRATCH
            if which=="read" and ((32<=off and off+n<=64) or (128<=off and off+n<=265)):
                return
            if which=="write" and ((0<=off and off+n<=16) or (64<=off and off+n<=96)
                or (success and 129<=off and off+n<=130)
                or (success and 137<=off and off+n<=265)):
                writes+=n;return
        deny(uc,"unadmitted "+which)
    def rd(uc,t,a,n,v,_):access("read",uc,a,n)
    def wr(uc,t,a,n,v,_):access("write",uc,a,n)
    def bad(uc,t,a,n,v,_):deny(uc,"unmapped");return False
    u.hook_add(UC_HOOK_CODE,on_code);u.hook_add(UC_HOOK_MEM_READ,rd);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    u.emu_start(entry,STOP,timeout=1_000_000,count=10000)
    require(not faults and u.reg_read(ac.UC_ARM_REG_PC)==STOP,"runtime frontier: "+str(faults))
    require(u.reg_read(ac.UC_ARM_REG_SP)==SP,"startup stack")
    require([u.reg_read(getattr(ac,"UC_ARM_REG_R"+str(i))) for i in range(4,12)]==regs[4:12],"callee-saved GPRs")
    expected=before.copy()
    if geometry:
        expected[:16]=bytes(16);expected[0]=1;expected[4]=1 if success else 2
        expected[64:96]=before[32:64]
        if success:
            expected[129]=0x80
            expected[137:265]=VERSION+bytes(128-len(VERSION))
    rc=u.reg_read(ac.UC_ARM_REG_R0)
    require(rc==(0 if success else 0xffffffff),"runtime return")
    require(bytes(u.mem_read(SCRATCH,PAGE))==expected,"scratch mismatch")
    require(bytes(u.mem_read(BASE,len(code)))==code,"code mutated")
    stack_after=bytes(u.mem_read(STACK,PAGE))
    require(stack_after[:0x800]==stack_before[:0x800] and stack_after[0xf00:]==stack_before[0xf00:],"stack envelope")
    return {"seed":seed,"treatment":treatment,"rc":rc,"scratch_sha256":sha(expected),
            "instruction_callbacks":steps,"observed_scratch_write_bytes":writes,
            "init_completed":geometry,"diagnostic_completed":success}

def main():
    report={"schema":"rdte.sd8887.composed-independent-runtime/1","verdict":"NOT_RUN","cases":[],
       "claim_ceiling":"SOURCE_BUILT_COMPOSED_ARM_RUNTIME_FIXTURE_ONLY",
       "actual_target_reset":False,"actual_target_memory_map":False,"native_sdio":False,
       "firmware_loader_container":False,"physical_access":False,"full_cre":False}
    try:
        require(__version__=="2.1.4","engine pin")
        verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/arm_build.py",W22,"64a1d0be860b580953750056cc239463c8522322")
        region=verified_file("historical-region","qualification/cre_wrt_r23_wave21/region_init.c",
            "9e3be5ea8280f8e4456da1e1fc719880e1e529db","4bee5a4c127e83e329e4dde4179aef2474dde070")
        version=verified_file("historical-diag","qualification/cre_wrt_r23_wave4/version_query.S",
            "0c74d6cf812625f0b961f5fa87189d672ae37d03","e94ee92cadf3e7ec8e7149371f9b946a7f916270")
        backend=verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/memory/backend.c",W22,"23e122319bf2da915a5209b302148beeb2e8895e")
        header=verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/memory/string.h",W22,"ac881af8b0117c0d09ae396062d7c750985a2bf3")
        startup=verified_file("historical-wave23","qualification/cre_wrt_r23_wave23/startup.S",W23,"2394a363e1e24dd67fd5c6cf8b2fefbe1cd1447c")
        runtime=verified_file("historical-wave23","qualification/cre_wrt_r23_wave23/runtime.c",W23,"eb317361e0d4ecf7066aaa100db79c8a37fb03a0")
        sources=[startup,runtime,region,version,backend]
        own,entry,info=build(OUT/"build","runtime_start",sources,["-I"+str(header.parent)])
        own2,entry2,info2=build(OUT/"replica","runtime_start",sources,["-I"+str(header.parent)])
        require(own==own2 and entry==entry2 and info["elf_sha256"]==info2["elf_sha256"],"build identity")
        require(info["bin_sha256"]=="0f66310787f97444f13c72bd1fd48d7056cb0b5db67f432d5a215df2b58dc222","candidate identity differs from predecessor build")
        report.update({"source_built":info,"identical_builds":2,"unicorn":__version__})
        for seed in (0x1234,0x9876):
            for treatment in ("valid","short_capacity","wrong_pointer","short_request","wrong_command","wrong_selector","nonzero_result"):
                report["cases"].append(execute(own,entry,seed,treatment))
        require(len(report["cases"])==14,"case count")
        report["verdict"]="PASS_COMPOSED_SOURCE_BUILT_ARM_RUNTIME"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
