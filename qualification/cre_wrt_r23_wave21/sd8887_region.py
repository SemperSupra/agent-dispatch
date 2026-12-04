#!/usr/bin/env python3
"""Compare original SD8887 region handlers with independent bounded C primitive.
Only ephemeral source-pinned code and synthetic scratch RAM are executed.
No target descriptor address, peripheral, native boot or physical device.
"""
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
from unicorn import (Uc,UcError,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,
    UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__)
from unicorn import arm_const as ac

BASE=0x10000000
PAGE=4096
STOP=0x200
PIN="c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0"
BLOB="997c24a0e34b3ccabd41c63dd2150d03039f894c"

def require(ok,msg):
    if not ok:raise ValueError(msg)

def load():
    root="historical-qemu"
    require(subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True,timeout=10).strip()==PIN,"donor commit")
    p=Path(root)/"qualification/cre_wrt_r23_wave18/sd8887_qemu.py";src=p.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==BLOB,"donor blob")
    spec=importlib.util.spec_from_file_location("qemu_donor",p)
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q);return q

def handler(q,image,entry,mode):
    size=44 if mode==0 else 40
    require(entry%4==0 and entry+size<=STOP and q.word(image,entry+size-4)==0xe12fff1e,"bounded return")
    require(q.word(image,entry)==(0xe3a03000 if mode==0 else 0xe2522010),"handler entry form")
    return entry+size

def run_original(image,entry,end,mode,src,dst,n,before,seed):
    touched=n&~3
    require(src%4==dst%4==0 and 0<=src<=PAGE-touched and 0<=dst<=PAGE-touched and 0<=n<=68,"scratch fixture geometry")
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(0,PAGE);u.mem_write(0,image[:PAGE]);u.mem_protect(0,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(BASE,PAGE,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(BASE,before)
    trace=[];reads=set();writes=set();fault=[]
    def deny(uc,reason):
        fault.append(reason);uc.emu_stop()
    def code(uc,a,nbytes,_):
        if not (entry<=a and a+nbytes<=end and nbytes==4):deny(uc,"outside original handler")
        else:trace.append(a)
    def access(which,uc,a,nbytes):
        lo=BASE+(src if which=="read" else dst)
        if (which=="read" and mode==0) or not (lo<=a and a+nbytes<=lo+touched):
            deny(uc,"unadmitted "+which);return
        (reads if which=="read" else writes).update(range(a-BASE,a-BASE+nbytes))
    def rd(uc,typ,a,nbytes,value,_):access("read",uc,a,nbytes)
    def wr(uc,typ,a,nbytes,value,_):access("write",uc,a,nbytes)
    def invalid(uc,typ,a,nbytes,value,_):deny(uc,"invalid memory");return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ,rd);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    for i in range(13):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),(seed+i*17)&0xffffffff)
    for reg,val in ((ac.UC_ARM_REG_R0,BASE+src),(ac.UC_ARM_REG_R1,BASE+dst),(ac.UC_ARM_REG_R2,n),(ac.UC_ARM_REG_LR,STOP)):
        u.reg_write(reg,val)
    u.emu_start(entry,STOP,timeout=500000,count=160)
    require(not fault and u.reg_read(ac.UC_ARM_REG_PC)==STOP and trace and trace[-1]==end-4,"handler did not return within envelope")
    require(reads==(set(range(src,src+touched)) if mode else set()),"source coverage")
    require(writes==set(range(dst,dst+touched)),"destination coverage")
    require(bytes(u.mem_read(0,PAGE))==image[:PAGE],"code changed")
    result=bytes(u.mem_read(BASE,PAGE))
    require(result[:dst]==before[:dst] and result[dst+touched:]==before[dst+touched:],"unrelated scratch change")
    return result,len(trace)

def model(lib,before,src,dst,n,mode):
    b=(ctypes.c_uint8*len(before)).from_buffer_copy(before)
    status=lib.init_region(b,len(b),src,dst,n,mode)
    return status,bytes(b)

def main():
    report={"schema":"rdte.sd8887.original-vs-independent-region-init/1","verdict":"NOT_RUN","handlers":[],
      "claim_ceiling":"ORIGINAL_ROUTINES_AND_INDEPENDENT_HOST_C_SCRATCH_ONLY","native_boot":False,
      "physical_access":False,"full_cre":False,"actual_descriptor_ranges_executed":False,
      "independent_target_firmware_built":False}
    try:
        require(__version__=="2.1.4","engine pin")
        q=load();l=q.load_donor();lib=ctypes.CDLL(str(Path("region-init.so").resolve()))
        lib.init_region.argtypes=[ctypes.POINTER(ctypes.c_uint8)]+[ctypes.c_size_t]*4+[ctypes.c_uint]
        lib.init_region.restype=ctypes.c_int
        for label,commit,size,digest,nloads,nsplits in l.SOURCES:
            _,data=l.obtain(commit,size,digest);groups,splits,counts=l.parse(data)
            require(counts[1]==nloads and len(splits)==nsplits and len(groups)==nsplits+1,"source framing")
            for i,records in enumerate(groups):
                im=q.region_image(records,records[0][0]>>28==10)
                start=0x7c+q.word(im,0x7c);end=0x7c+q.word(im,0x80)
                require(0<=start<end<=len(im) and (end-start)%16==0,"table bounds")
                selectors=sorted({q.word(im,a+12) for a in range(start,end,16)})
                for entry in selectors:
                    mode=int(label=="p189" and i==1 and entry==0x84)
                    finish=handler(q,im,entry,mode);accepted=tail=overlap=overlap_diff=steps=0
                    for seed in (0x1234,0x9876):
                        before=bytes(((a*37+(a>>4)*13+seed)&255) for a in range(PAGE))
                        for skew in (0,4):
                            src=0x100+skew;dst=0x500+skew
                            for n in range(69):
                                out,c=run_original(im,entry,finish,mode,src,dst,n,before,seed);steps+=c
                                k=n&~3;expect=bytearray(before)
                                expect[dst:dst+k]=before[src:src+k] if mode else bytes(k)
                                require(out==expect,"original word-tail differential mismatch")
                                rc,ind=model(lib,before,src,dst,n,mode)
                                if n%4:
                                    require(rc==-1 and ind==before,"unaligned length not denied");tail+=1
                                else:
                                    require(rc==0 and ind==out,"aligned independent differential mismatch");accepted+=1
                        if mode:
                            for src,dst in ((0x100,0x104),(0x104,0x100),(0x100,0x100)):
                                for n in (8,16,20,32,36):
                                    out,c=run_original(im,entry,finish,mode,src,dst,n,before,seed);steps+=c
                                    expected=bytearray(before)
                                    # Observable original forward 16-,8-,4-byte block ordering, not memmove.
                                    pos=0
                                    while n-pos>=16:
                                        expected[dst+pos:dst+pos+16]=expected[src+pos:src+pos+16];pos+=16
                                    for chunk in (8,4):
                                        if n-pos>=chunk:
                                            expected[dst+pos:dst+pos+chunk]=expected[src+pos:src+pos+chunk];pos+=chunk
                                    require(out==expected,"original overlap block ordering")
                                    rc,ind=model(lib,before,src,dst,n,mode)
                                    if src==dst:require(rc==0 and ind==out==before,"identical range")
                                    else:require(rc==-1 and ind==before,"overlap not denied")
                                    mm=bytearray(before);mm[dst:dst+n]=before[src:src+n]
                                    overlap+=1;overlap_diff+=out!=mm
                    report["handlers"].append({"version":label,"group":i,"source_sha256":digest,"entry":hex(entry),
                      "operation":"copy" if mode else "zero","aligned_differential_pass":accepted,
                      "nonword_tail_observations_and_candidate_denials":tail,"overlap_or_same_range_observations":overlap,
                      "original_not_memmove_count":overlap_diff,"original_instruction_callbacks":steps})
        require(len(report["handlers"])==6,"handler count")
        before=bytes([0xa5])*PAGE
        controls=[(0,1,4,0),(1,4,4,1),(0,PAGE-4,8,0),(PAGE-4,0,8,1),(0,0,4,2),
                  (0,2**64-1,4,0),(2**64-1,0,4,1),(0,0,2**64-1,0)]
        for src,dst,n,mode in controls:require(model(lib,before,src,dst,n,mode)==(-1,before),"candidate boundary control")
        report["candidate_negative_controls"]=len(controls)
        report["verdict"]="PASS_WORD_DOMAIN_ORIGINAL_VS_INDEPENDENT_C"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-sd8887-region");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True));return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
