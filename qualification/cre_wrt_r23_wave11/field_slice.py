#!/usr/bin/env python3
"""Read-only bounded observation of an already recovered field-initialization slice.

Compare the historical fixture length with the exact source-derived command
length. Vendor input remains transient; only aggregate observations leave scratch.
No entry/dispatcher emulation, ROM substitution, post-fill execution, device
connection, successful command completion or generated replacement image.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, __version__
from unicorn.arm_const import UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R10, UC_ARM_REG_SP, UC_ARM_REG_PC

OUT=Path("out-field-slice")
OUT.mkdir(exist_ok=True)
PIN="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
DONOR=Path("historical-donor/scripts/wrt3200acm_fw_to_elf.py")
DONOR_COMMIT="a9da6653c265ef17c7f6faecbd626246deb71f75"
DONOR_BLOB="e53055f764a4f3ca7af56aa480cfb4d0c37eef86"
START=0x38148
STOP=0x381d0
PAGE=4096
CMD,STATE,STACK=0x10000000,0x10010000,0x10020000
FIELDS=((8,10),(12,14),(20,32),(40,41))
report={"schema":"rdte.wrt.original-field-slice-length-comparison/1",
        "claim_ceiling":"ORIGINAL_BOUNDED_FIELD_INITIALIZATION_SLICE_ONLY",
        "original_firmware_slice_executed":False,"native_driver_executed":False,
        "native_command_completion_qualified":False,"original_post_fill_executed":False,
        "replacement_equivalence_qualified":False,"physical_device_accessed":False,
        "firmware_replaced":False,"f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(b):
    return hashlib.sha256(b).hexdigest()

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

def request(size,cookie):
    b=bytearray(size)
    struct.pack_into("<HH",b,0,3,size)
    b[14:20]=b"\xff"*6
    struct.pack_into("<I",b,40,cookie)
    return bytes(b)

def expected(q,region,mcast):
    # Oracle for previously observed individual fields only, never a full response.
    b=bytearray(q)
    b[8]=7;b[9]=2
    struct.pack_into("<H",b,12,mcast)
    struct.pack_into("<H",b,20,region)
    struct.pack_into("<H",b,22,3)
    struct.pack_into("<I",b,24,0x0903020c)
    struct.pack_into("<I",b,28,0x2000)
    b[40]|=1
    return bytes(b)

def observe(code,n,region,mcast,cookie,fill):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(0,(len(code)+PAGE-1)&~(PAGE-1));u.mem_write(0,code)
    u.mem_protect(0,(len(code)+PAGE-1)&~(PAGE-1),UC_PROT_READ|UC_PROT_EXEC)
    for a in (CMD,STATE,STACK):
        u.mem_map(a,PAGE,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(a,bytes([fill])*PAGE)
    p=CMD+32
    q=request(n,cookie)
    u.mem_write(p,q)
    u.mem_write(STATE+0xf8,struct.pack("<H",region))
    u.mem_protect(STATE,PAGE,UC_PROT_READ)
    before=bytes(u.mem_read(CMD,PAGE))
    state=bytes(u.mem_read(STATE,PAGE))
    trace=[];writes=[];violations=[]
    def on_code(uc,a,size,user):
        trace.append((a,size))
        # Do not follow any unexpected edge, or enter post-fill/runtime code.
        if not (START<=a<STOP and a+size<=STOP or 0xe350<=a<0xe358 and a+size<=0xe358):
            violations.append("unexpected_instruction_region")
            uc.emu_stop()
    def on_write(uc,access,a,size,value,user):
        writes.append((a,size))
        if not (any(p+lo<=a and a+size<=p+hi for lo,hi in FIELDS) or STACK<=a and a+size<=STACK+PAGE):
            violations.append("unexpected_write_region")
            uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,on_code)
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.reg_write(UC_ARM_REG_R4,p)
    u.reg_write(UC_ARM_REG_R5,STATE)
    u.reg_write(UC_ARM_REG_R10,mcast)
    u.reg_write(UC_ARM_REG_SP,STACK+PAGE-0x100)
    u.emu_start(START,STOP,timeout=1000000,count=1000)
    assert not violations and u.reg_read(UC_ARM_REG_PC)==STOP,"observation boundary mismatch"
    assert 0<len(trace)<1000
    after=bytes(u.mem_read(CMD,PAGE))
    assert after==before[:32]+expected(q,region,mcast)+before[32+n:],"field or guard mismatch"
    assert bytes(u.mem_read(STATE,PAGE))==state
    assert u.reg_read(UC_ARM_REG_PC)==STOP
    # Compare results after dropping only the deliberately different length field.
    normalized=bytearray(after[32:32+120]);normalized[2:4]=b"\0\0"
    return {"field_match":True,"guards_preserved":True,"state_preserved":True,
            "header_unchanged":after[32:40]==q[:8],
            "reached_before_post_fill":True,"instruction_count":len(trace),
            "normalized_field_observation_sha256":sha(normalized),
            "trace_sha256":sha(json.dumps(trace,separators=(",",":")).encode()),
            "write_shape_sha256":sha(json.dumps(writes,separators=(",",":")).encode())}

def main():
    assert __version__=="2.1.4"
    report["engine"]="Unicorn "+__version__
    low=acquire()
    for i,(region,mcast,cookie) in enumerate(((0,0,0),(0x10,32,1),(0x1234,0x55aa,0xa0),(0xffff,0xffff,0xffffffff))):
        pair={}
        for n in (120,128):
            a=observe(low,n,region,mcast,cookie,0xa5)
            b=observe(low,n,region,mcast,cookie,0x5a)
            assert a==b and a["header_unchanged"]
            pair[str(n)]=a
        assert pair["120"]==pair["128"],"length treatment differs"
        report["cases"].append({"case":i,"treatments":[120,128],"replicates_per_treatment":2,
                                "matched_observation":pair["120"],"both_treatments_match":True})
    assert len(report["cases"])==4
    report["original_firmware_slice_executed"]=True
    report["total_slice_executions"]=16
    report["verdict"]="PASS_ORIGINAL_BOUNDED_FIELD_SLICE_LENGTH_COMPARISON"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
