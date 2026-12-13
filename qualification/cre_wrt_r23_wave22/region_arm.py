#!/usr/bin/env python3
"""Source-built ARM region initializer versus original SD8887 descriptor sizes.
All data addresses are relocated to disposable scratch, not target addresses.
"""
import json
import importlib.util
from pathlib import Path
import struct
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,
    UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__)
from unicorn import arm_const as ac
from arm_build import build, verified_file, require,sha, BASE

ROOT=Path(__file__).parent
OUT=Path("out-region-arm")
SCRATCH=0x10000000
CAP=0x80000
STACK=0x20000000
PAGE=4096
STOP=0x30000000
SRC=0x100
DST=0x40000

def module(root,path,pin,blob,name):
    p=verified_file(root,path,pin,blob)
    spec=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def execute(code,codebase,entry,end,before,src,dst,n,mode,seed,candidate,admit=True):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(codebase,(len(code)+PAGE-1)&~(PAGE-1))
    u.mem_write(codebase,code);u.mem_protect(codebase,(len(code)+PAGE-1)&~(PAGE-1),UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(SCRATCH,CAP,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(SCRATCH,before)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    sp=STACK+0xf00
    u.mem_write(STACK,bytes([0xa5])*PAGE)
    if candidate:u.mem_write(sp,struct.pack("<II",n,mode))
    stack_before=bytes(u.mem_read(STACK,PAGE))
    seedregs=[(seed+17*i)&0xffffffff for i in range(13)]
    for i,val in enumerate(seedregs):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),val)
    args=(SCRATCH,CAP,src,dst) if candidate else (SCRATCH+src,SCRATCH+dst,n)
    for i,val in enumerate(args):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),val)
    u.reg_write(ac.UC_ARM_REG_SP,sp);u.reg_write(ac.UC_ARM_REG_LR,STOP)
    fault=[];count=0;reads=writes=0
    def deny(uc,reason):
        fault.append(reason);uc.emu_stop()
    def on_code(uc,a,size,_):
        nonlocal count
        count+=1
        if not (entry<=a and a+size<=end and size==4):deny(uc,"outside admitted code")
    def access(which,uc,a,size):
        nonlocal reads,writes
        if candidate and STACK+0x800<=a and a+size<=sp+8:return
        lo=SCRATCH+(src if which=="read" else dst)
        if not admit or (which=="read" and mode==0) or not(lo<=a and a+size<=lo+n):
            deny(uc,"unadmitted "+which);return
        if which=="read":reads+=size
        else:writes+=size
    def rd(uc,typ,a,size,value,_):access("read",uc,a,size)
    def wr(uc,typ,a,size,value,_):access("write",uc,a,size)
    def invalid(uc,typ,a,size,value,_):deny(uc,"invalid memory");return False
    u.hook_add(UC_HOOK_CODE,on_code);u.hook_add(UC_HOOK_MEM_READ,rd);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.emu_start(entry,STOP,timeout=12_000_000,count=2_000_000)
    require(not fault and u.reg_read(ac.UC_ARM_REG_PC)==STOP,"bounded return failed: "+str(fault))
    require(bytes(u.mem_read(codebase,len(code)))==code,"code changed")
    if candidate:
        require(u.reg_read(ac.UC_ARM_REG_SP)==sp,"stack imbalance")
        for i in range(4,12):require(u.reg_read(getattr(ac,"UC_ARM_REG_R"+str(i)))==seedregs[i],"callee-saved register")
        stack_after=bytes(u.mem_read(STACK,PAGE))
        require(stack_after[:0x800]==stack_before[:0x800] and stack_after[0xf08:]==stack_before[0xf08:],"stack envelope")
    else:require(u.reg_read(ac.UC_ARM_REG_SP)==sp,"original stack imbalance")
    result=bytes(u.mem_read(SCRATCH,CAP))
    if admit:
        require(result[:dst]==before[:dst] and result[dst+n:]==before[dst+n:],"unrelated scratch change")
        if not candidate:require(writes==n and reads==(n if mode else 0),"original exact byte access count")
    else:require(result==before and reads==writes==0,"denial mutated scratch")
    return result,u.reg_read(ac.UC_ARM_REG_R0),count

def main():
    report={"schema":"rdte.sd8887.arm-region-descriptor-sizes/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_AND_INDEPENDENT_ARM_FUNCTION_SCRATCH_ONLY",
      "physical_access":False,"native_boot":False,"full_cre":False,"actual_descriptor_addresses_executed":False}
    try:
        require(__version__=="2.1.4","engine pin")
        q=module("historical-qemu","qualification/cre_wrt_r23_wave18/sd8887_qemu.py",
          "c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0","997c24a0e34b3ccabd41c63dd2150d03039f894c","qemu_donor")
        l=q.load_donor()
        srcfile=verified_file("historical-region","qualification/cre_wrt_r23_wave21/region_init.c",
          "9e3be5ea8280f8e4456da1e1fc719880e1e529db","4bee5a4c127e83e329e4dde4179aef2474dde070")
        sources=[srcfile,ROOT/"memory/backend.c"]
        own,entry,info=build(OUT/"build","init_region",sources,["-I"+str(ROOT/"memory")])
        own2,entry2,info2=build(OUT/"replica","init_region",sources,["-I"+str(ROOT/"memory")])
        require(own==own2 and entry==entry2 and info["elf_sha256"]==info2["elf_sha256"],"nonreproducible build")
        report.update({"source_built":info,"identical_builds":2,"unicorn":__version__})
        counts={"copy":0,"zero":0};nmax=0
        patterns={seed:bytes((i*37+(i>>4)*13+seed)&255 for i in range(CAP)) for seed in (0x1234,0x9876)}
        for label,commit,size,digest,nloads,nsplits in l.SOURCES:
            _,data=l.obtain(commit,size,digest);groups,splits,counts0=l.parse(data)
            require(counts0[1]==nloads and len(splits)==nsplits and len(groups)==nsplits+1,"source framing")
            for i,records in enumerate(groups):
                im=q.region_image(records,records[0][0]>>28==10)
                start=0x7c+q.word(im,0x7c);end=0x7c+q.word(im,0x80)
                require(0<=start<end<=len(im) and (end-start)%16==0,"table")
                for a in range(start,end,16):
                    s,d,n,op=struct.unpack_from("<4I",im,a)
                    mode=int(label=="p189" and i==1 and op==0x84)
                    finish=op+(40 if mode else 44)
                    require(op%4==0 and finish<=0x200 and q.word(im,finish-4)==0xe12fff1e,"handler bounds")
                    require(q.word(im,op)==(0xe2522010 if mode else 0xe3a03000),"handler form")
                    require(0<n<=138960 and n%4==0 and d%4==0 and (not mode or s%4==0)
                      and d+n<=1<<32 and (not mode or s+n<=1<<32),"descriptor geometry")
                    if mode:require(s+n<=d or d+n<=s,"descriptor overlap")
                    witnesses=[]
                    for seed,before in patterns.items():
                        expected=bytearray(before)
                        expected[DST:DST+n]=before[SRC:SRC+n] if mode else bytes(n)
                        original,_,oc=execute(im[:PAGE],0,op,finish,before,SRC,DST,n,mode,seed,False)
                        replacement,rc,cc=execute(own,BASE,entry,BASE+len(own),before,SRC,DST,n,mode,seed,True)
                        require(original==replacement==expected and rc==0,"descriptor-length differential mismatch")
                        witnesses.append({"seed":seed,"original_instruction_callbacks":oc,"candidate_instruction_callbacks":cc,
                          "scratch_sha256":sha(replacement)})
                    counts["copy" if mode else "zero"]+=1;nmax=max(nmax,n)
                    report["cases"].append({"version":label,"group":i,"source_sha256":digest,"record":(a-start)//16,
                      "operation":"copy" if mode else "zero","length":n,"replicates":witnesses})
        require(counts=={"copy":1,"zero":28} and nmax==138960,"prior descriptor counts")
        before=patterns[0x1234]
        controls=[(0,1,4,0),(1,4,4,1),(0,CAP-4,8,0),(CAP-4,0,8,1),(0,0,4,2),
                  (0,0xffffffff,4,0),(0xffffffff,0,4,1),(0,0,0xffffffff,0),(4,8,8,1),(0,0,7,0)]
        for s,d,n,m in controls:
            out,rc,c=execute(own,BASE,entry,BASE+len(own),before,s,d,n,m,0x1234,True,False)
            require(out==before and rc==0xffffffff,"negative control")
        report.update({"descriptor_counts":counts,"max_length":nmax,"candidate_negative_controls":len(controls),
          "verdict":"PASS_ORIGINAL_VS_SOURCE_BUILT_ARM_DESCRIPTOR_SIZES"})
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="cases"},sort_keys=True))
    print("descriptor cases:",len(report["cases"]))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
