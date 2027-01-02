#!/usr/bin/env python3
"""Observe the original post-fill prefix, without executing the allocator.

Uses a digest-verified public firmware input. No vendor bytes in receipts,
no invented service, new mappings of unknown regions, device or RF effects.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

OUT=Path("out-postfill")
OUT.mkdir(exist_ok=True)
PIN="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
DONOR=Path("historical-donor/scripts/wrt3200acm_fw_to_elf.py")
DONOR_COMMIT="a9da6653c265ef17c7f6faecbd626246deb71f75"
DONOR_BLOB="e53055f764a4f3ca7af56aa480cfb4d0c37eef86"
START,STOP,ALLOC=0x3b038,0x3b110,0x23a8
STACK,GUARD,RETURN=0x10020000,0x10000000,0x10030000
PAGE=4096
report={"schema":"rdte.wrt.original-postfill-first-boundary/1",
        "claim_ceiling":"ORIGINAL_POSTFILL_PREFIX_OBSERVATION_ONLY",
        "allocator_executed":False,"postfill_completed":False,
        "actual_hostcmd_completion_qualified":False,"native_driver_executed":False,
        "unknown_external_region_mapped":False,"external_service_substituted":False,
        "physical_device_accessed":False,"firmware_replaced":False,
        "f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(b):return hashlib.sha256(b).hexdigest()

def acquire():
    assert subprocess.check_output(["git","-C","historical-donor","rev-parse","HEAD"],text=True,timeout=10).strip()==DONOR_COMMIT
    src=DONOR.read_bytes()
    assert hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==DONOR_BLOB
    spec=importlib.util.spec_from_file_location("public_record_parser",DONOR)
    parser=importlib.util.module_from_spec(spec);spec.loader.exec_module(parser)
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"input.bin"
        subprocess.run(["curl","-fL","--connect-timeout","15","--max-time","80",
                        "https://raw.githubusercontent.com/kaloz/mwlwifi/db97edf20fadea2617805006f5230665fadc6a8c/bin/firmware/88W8964.bin",
                        "-o",str(path)],check=True,timeout=90,stdout=subprocess.DEVNULL)
        data=path.read_bytes()
    assert len(data)==451040 and sha(data)==PIN,"firmware identity mismatch"
    records=parser.parse_records(data)
    ranges=parser.merge_ranges(records)
    low=[bytes(r["data"]) for r in ranges if r["address"]==0]
    assert len(low)==1 and STOP<=len(low[0])<=0x100000
    report.update({"source_sha256":PIN,"source_bytes":len(data),"record_count":len(records),
                   "parser_blob":DONOR_BLOB,"parser_commit":DONOR_COMMIT,
                   "loaded_original_code_sha256":sha(low[0])})
    return low[0]


def observe(code,seed,fill):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    end=(len(code)+PAGE-1)&~(PAGE-1)
    u.mem_map(0,end);u.mem_write(0,code);u.mem_protect(0,end,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_write(STACK,bytes([fill])*PAGE)
    u.mem_map(GUARD,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_write(GUARD,bytes([fill])*PAGE);u.mem_protect(GUARD,PAGE,UC_PROT_READ)
    guard=bytes(u.mem_read(GUARD,PAGE))
    trace=[];writes=[];faults=[];boundary=[]
    def on_code(uc,a,n,user):
        if a==ALLOC:
            boundary.append({"type":"FIRST_ALLOCATOR_ENTRY","first_argument":uc.reg_read(UC_ARM_REG_R0)})
            uc.emu_stop()
            return
        if not (START<=a and a+n<=STOP):
            boundary.append({"type":"UNEXPECTED_CONTROL_FLOW"})
            uc.emu_stop()
            return
        trace.append((a,n))
    def on_write(uc,access,a,n,value,user):
        if not (STACK<=a and a+n<=STACK+PAGE):
            boundary.append({"type":"NON_STACK_WRITE_ATTEMPT"})
            uc.emu_stop()
        else:writes.append((a-STACK,n))
    def invalid(uc,access,a,n,value,user):
        faults.append({"type":int(access),"width":n,"address":hex(a)})
        return False
    u.hook_add(UC_HOOK_CODE,on_code)
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    for i,r in enumerate((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7)):
        u.reg_write(r,(seed+i*17)&0xffffffff)
    u.reg_write(UC_ARM_REG_SP,STACK+PAGE-0x100)
    u.reg_write(UC_ARM_REG_LR,RETURN)
    error=None
    try:u.emu_start(START,RETURN,timeout=500000,count=150)
    except UcError as ex:error=type(ex).__name__
    assert bytes(u.mem_read(GUARD,PAGE))==guard
    return {"boundary":boundary,"faults":faults,"emulator_error":error,
            "instruction_count":len(trace),"instruction_trace_sha256":sha(json.dumps(trace,separators=(",",":")).encode()),
            "stack_write_shape_sha256":sha(json.dumps(writes,separators=(",",":")).encode()),
            "protected_buffer_unchanged":True}

def main():
    assert __version__=="2.1.4"
    report["engine"]="Unicorn "+__version__
    low=acquire()
    assert len(low)>=STOP+4
    for i,seed in enumerate((0,1,GUARD,0xffffffff)):
        a=observe(low,seed,0xa5);b=observe(low,seed,0x5a)
        report["cases"].append({"case":i,"replicates":2,"repeatable":a==b,"observed":a})
        assert a==b,"prefix witness not reproducible"
    first=[x["observed"] for x in report["cases"]]
    report["all_boundary_observations_match"]=all(x==first[0] for x in first)
    assert report["all_boundary_observations_match"],"entry-state dependency observed"
    assert first[0]["boundary"]==[{"type":"FIRST_ALLOCATOR_ENTRY","first_argument":11136}] and not first[0]["faults"] and first[0]["emulator_error"] is None,"expected first allocation frontier not observed"
    report["total_prefix_executions"]=8
    report["verdict"]="PASS_ORIGINAL_POSTFILL_FIRST_DEPENDENCY_OBSERVED"

try:main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
