#!/usr/bin/env python3
"""Bounded original allocator entry observation; no synthetic allocator service.
Only lawfully acquired digest-pinned public input, ephemeral bytes, derived receipts.
Never map an unresolved external region or claim native initialization equivalence.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from unicorn import (Uc,UcError,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,
    UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__)
from unicorn import arm_const as ac

PIN="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
DONOR_COMMIT="a9da6653c265ef17c7f6faecbd626246deb71f75"
DONOR_BLOB="e53055f764a4f3ca7af56aa480cfb4d0c37eef86"
DONOR=Path("historical-donor/scripts/wrt3200acm_fw_to_elf.py")
START,PREFIX_END,ALLOC,ALLOC_END=0x3b038,0x3b110,0x23a8,0x23e8
STACK,RETURN,PAGE=0x10020000,0x10030000,4096

def sha(b):return hashlib.sha256(b).hexdigest()
def require(value,msg):
    if not value:raise ValueError(msg)
def acquire():
    require(subprocess.check_output(["git","-C","historical-donor","rev-parse","HEAD"],text=True,timeout=10).strip()==DONOR_COMMIT,"parser commit")
    src=DONOR.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==DONOR_BLOB,"parser blob")
    spec=importlib.util.spec_from_file_location("public_record_parser",DONOR)
    parser=importlib.util.module_from_spec(spec);spec.loader.exec_module(parser)
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"input.bin"
        subprocess.run(["curl","-fL","--connect-timeout","15","--max-time","80",
          "https://raw.githubusercontent.com/kaloz/mwlwifi/db97edf20fadea2617805006f5230665fadc6a8c/bin/firmware/88W8964.bin",
          "-o",str(path)],check=True,timeout=90,stdout=subprocess.DEVNULL)
        data=path.read_bytes()
    require(len(data)==451040 and sha(data)==PIN,"firmware identity")
    records=parser.parse_records(data)
    ranges=parser.merge_ranges(records)
    low=[bytes(r["data"]) for r in ranges if r["address"]==0]
    require(len(low)==1 and PREFIX_END<=len(low[0])<=0x100000,"original low range")
    return low[0],len(records)

def observe(code,seed,fill):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    end=(len(code)+PAGE-1)&~(PAGE-1)
    u.mem_map(0,end);u.mem_write(0,code);u.mem_protect(0,end,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_write(STACK,bytes([fill])*PAGE)
    trace=[];stack_access=[];prefix_image_reads=[];frontier=[];faults=[];entry=[]
    def stop(uc,kind,**detail):
        if not frontier:frontier.append({"kind":kind,**detail})
        uc.emu_stop()
    def on_code(uc,a,n,user):
        if not entry and a==ALLOC:
            entry.append({"argument":uc.reg_read(ac.UC_ARM_REG_R0),"lr":uc.reg_read(ac.UC_ARM_REG_LR)})
        lo,hi=(ALLOC,ALLOC_END) if entry else (START,PREFIX_END)
        if not (lo<=a and a+n<=hi):
            stop(uc,"CONTROL_OUTSIDE_BOUNDED_SLICE",address=hex(a))
            return
        trace.append((a,n))
    def on_read(uc,access,a,n,value,user):
        if STACK<=a and a+n<=STACK+PAGE:
            stack_access.append(("read",a-STACK,n))
        elif not entry and 0<=a and a+n<=len(code):
            prefix_image_reads.append((a,n))
        else:
            # Stop at an attempted non-stack read; mapped image is not proof of
            # initialized runtime state. Hook stop does not prove access did not happen.
            stop(uc,"NON_STACK_READ_ATTEMPT",address=hex(a),width=n,
                 in_original_low_image=0<=a and a+n<=len(code))
    def on_write(uc,access,a,n,value,user):
        if STACK<=a and a+n<=STACK+PAGE:
            stack_access.append(("write",a-STACK,n))
        else:
            stop(uc,"NON_STACK_WRITE_ATTEMPT",address=hex(a),width=n)
    def invalid(uc,access,a,n,value,user):
        faults.append({"access":int(access),"address":hex(a),"width":n})
        stop(uc,"UNMAPPED_OR_PROTECTED_ACCESS",address=hex(a),width=n)
        return False
    u.hook_add(UC_HOOK_CODE,on_code)
    u.hook_add(UC_HOOK_MEM_READ,on_read)
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    for i in range(13):
        u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),(seed+i*17)&0xffffffff)
    u.reg_write(ac.UC_ARM_REG_SP,STACK+PAGE-0x100)
    u.reg_write(ac.UC_ARM_REG_LR,RETURN)
    error=None
    try:u.emu_start(START,RETURN,timeout=500000,count=160)
    except UcError as ex:error=str(ex)
    require(bytes(u.mem_read(0,len(code)))==code,"original image changed")
    require(entry and entry[0]["argument"]==11136,"prior entry witness not reproduced")
    require(frontier,"budget ended without classified frontier")
    return {"entry":entry[0],"frontier":frontier[0],"faults":faults,
            "emulator_error":error,"trace_count":len(trace),
            "allocator_instruction_callbacks":sum(ALLOC<=a<ALLOC_END for a,n in trace),
            "trace_sha256":sha(json.dumps(trace,separators=(",",":")).encode()),
            "stack_access_shape_sha256":sha(json.dumps(stack_access,separators=(",",":")).encode()),
            "prefix_image_reads":len(prefix_image_reads),"original_image_unchanged":True}

def main():
    report={"schema":"rdte.original-allocator-entry-frontier/1",
            "claim_ceiling":"BOUNDED_ORIGINAL_INSTRUCTION_OBSERVATION_ONLY",
            "original_firmware_sha256":PIN,"parser_commit":DONOR_COMMIT,
            "allocator_completed":False,"actual_native_initialization":False,
            "external_service_substituted":False,"unknown_external_region_mapped":False,
            "physical_access":False,"native_driver":False,"full_cre":False,"f3_accepted":False,
            "cases":[],"verdict":"NOT_RUN"}
    try:
        require(__version__=="2.1.4","engine version")
        report["engine"]="Unicorn "+__version__
        code,n=acquire()
        report.update({"record_count":n,"loaded_low_sha256":sha(code)})
        for seed in (0,0xffffffff):
            for fill in (0xa5,0x5a):
                a=observe(code,seed,fill);b=observe(code,seed,fill)
                require(a==b,"same treatment not repeatable")
                report["cases"].append({"seed":seed,"fill":fill,"replicates":2,"observed":a})
        report["executions"]=8
        report["verdict"]="PASS_BOUNDED_ALLOCATOR_ENTRY_FRONTIER"
    except Exception as ex:
        report["verdict"]="BLOCKED_OR_FALSIFIED"
        report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
    out=Path("out-allocator");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":
    raise SystemExit(main())
