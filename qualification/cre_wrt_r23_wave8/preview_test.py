#!/usr/bin/env python3
"""Actual independent ARM preview execution; no radio or native driver."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_MEM_WRITE, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR

HERE=Path(__file__).parent
OUT=Path("out-hw-preview"); OUT.mkdir(exist_ok=True)
CODE,STOP,STACK,REQUEST,CONFIG,OUTPUT=0x10000,0x20000,0x30000,0x40000,0x50000,0x60000
report={"schema":"rdte.independent-primary-radio-spec-preview/1",
        "claim_ceiling":"SOURCE_BUILT_PARTIAL_READ_ONLY_PREVIEW_ONLY",
        "actual_hostcmd_response_generated":False,"original_firmware_executed":False,
        "native_driver_executed":False,"actual_device_identity_claimed":False,
        "runtime_allocation_qualified":False,"dma_qualified":False,
        "firmware_replaced":False,"physical_device_or_rf":False,
        "f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cmd(args):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=60)

def build(d):
    a,e,raw=d/"preview.o",d/"preview.elf",d/"preview.bin"
    cmd(["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(a),str(HERE/"hw_spec_preview.S")])
    cmd(["arm-none-eabi-ld","-Ttext=0x10000","-e","hw_spec_preview","-o",str(e),str(a)])
    cmd(["arm-none-eabi-objcopy","-O","binary",str(e),str(raw)])
    b=raw.read_bytes()
    assert 0<len(b)<4096
    return b

def request(seq=0,macid=0,cookie=0):
    b=bytearray(120)
    struct.pack_into("<HHBBH",b,0,3,120,seq,macid,0)
    b[14:20]=bytes([255])*6
    struct.pack_into("<I",b,40,cookie)
    return bytes(b)

def configuration(version=1,mac=b"\x02\x00\x00\x00\x00\x01",release=0x10000):
    return bytes([version])+mac+b"\0"+struct.pack("<I",release)

def trial(code,req,cfg,actual_size,expected,offset=17,nullarg=None):
    assert len(req)==120 and len(cfg)==12
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(CODE,4096);u.mem_write(CODE,code);u.mem_protect(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    for addr in (STACK,REQUEST,CONFIG,OUTPUT):
        u.mem_map(addr,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(addr,b"\xa5"*4096)
    u.mem_write(REQUEST+offset,req)
    u.mem_write(CONFIG+offset,cfg)
    before={addr:bytes(u.mem_read(addr,4096)) for addr in (REQUEST,CONFIG,OUTPUT)}
    u.mem_protect(REQUEST,4096,UC_PROT_READ);u.mem_protect(CONFIG,4096,UC_PROT_READ)
    args=[REQUEST+offset,actual_size,CONFIG+offset,OUTPUT+offset]
    if nullarg is not None:args[nullarg]=0
    for reg,val in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args):
        u.reg_write(reg,val)
    u.reg_write(UC_ARM_REG_SP,STACK+4096);u.reg_write(UC_ARM_REG_LR,STOP)
    writes=[]
    u.hook_add(UC_HOOK_MEM_WRITE,lambda uc,a,addr,n,value,user:writes.append((addr,n)))
    u.emu_start(CODE,STOP,timeout=500000,count=1500)
    assert u.reg_read(UC_ARM_REG_PC)==STOP and u.reg_read(UC_ARM_REG_SP)==STACK+4096
    for addr in (REQUEST,CONFIG):
        assert bytes(u.mem_read(addr,4096))==before[addr]
    actual=bytes(u.mem_read(OUTPUT,4096))
    result=u.reg_read(UC_ARM_REG_R0)
    assert all(STACK<=a and a+n<=STACK+4096 or OUTPUT+offset<=a and a+n<=OUTPUT+offset+16 for a,n in writes)
    if expected:
        assert result==1
        assert actual==before[OUTPUT][:offset]+b"PVW1"+cfg+before[OUTPUT][offset+16:]
        outcome="PARTIAL_PREVIEW"
    else:
        assert result==0xffffffff and actual==before[OUTPUT]
        assert not any(OUTPUT<=a<OUTPUT+4096 for a,n in writes)
        outcome="REFUSED"
    return {"outcome":outcome,"input_unchanged":True,"configuration_unchanged":True,"output_guards_intact":True,"hostcmd_completion_claimed":False}

def modify(b,i,value):
    a=bytearray(b);a[i]=value;return bytes(a)

def main():
    assert __version__=="2.1.4"
    raw=(HERE/"source_facts.json").read_bytes()
    f=json.loads(raw)["facts"]
    assert f["command"]==3 and f["wire_size"]==120 and f["header_size"]==8 and f["queue_count"]==20
    assert f["offsets"]["permanent_addr"]==14 and f["offsets"]["fw_awake_cookie"]==40 and f["offsets"]["wcb_base"]==44
    assert f["ndp_get_consumers"]==["permanent_addr","fw_release_num","version"]
    report["source_manifest_sha256"]=sha(raw)
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        x=build(Path(a));y=build(Path(b))
    assert x==y
    report.update({"binary_size":len(x),"binary_sha256":sha(x),"reproducible_build":True})
    for seq,macid,cookie in ((0,0,0),(1,3,123),(255,16,0xffffffff)):
        for version in (1,2):
            q=request(seq,macid,cookie)
            c=configuration(version=version,mac=bytes([2,0,0,0,0,version]),release=version<<16)
            a=trial(x,q,c,120,True,16);b=trial(x,q,c,120,True,17)
            assert a==b
            report["cases"].append({"case":"fixture_preview_repeat","replicates":2,**a})
    q=request();c=configuration()
    for name,i,v in (("bad_command",0,4),("response_flag",1,128),("bad_length",2,119),("bad_length_high",3,1),("bad_result",6,1),("response_only_prefix",8,1),("nonbroadcast",14,2),("nonbroadcast_tail",19,0),("response_only_middle",24,1),("response_only_tail",119,1)):
        report["cases"].append({"case":name,**trial(x,modify(q,i,v),c,120,False)})
    for name,i,v in (("zero_fixture_version",0,0),("nonlocal_fixture_identity",1,0),("multicast_fixture_identity",1,3),("bad_fixture_padding",7,1)):
        report["cases"].append({"case":name,**trial(x,q,modify(c,i,v),120,False)})
    for n in (0,119,121):
        report["cases"].append({"case":"wrong_actual_size","size":n,**trial(x,q,c,n,False)})
    for arg in (0,2,3):
        report["cases"].append({"case":"null_fixture_argument","argument":arg,**trial(x,q,c,120,False,nullarg=arg)})
    assert len(report["cases"])==26 and sum(c["outcome"]=="PARTIAL_PREVIEW" for c in report["cases"])==6
    report["verdict"]="PASS_INDEPENDENT_PRIMARY_SPEC_PREVIEW"
try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
