#!/usr/bin/env python3
"""Offline execution of an independently authored read-only ARM diagnostic."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE=Path(__file__).parent
OUT=Path("out-version-query")
OUT.mkdir(exist_ok=True)
BASE=0x10000
STOP=0x20000
BUFFER=0x30000
SIZE=137
VERSION=b"RDTE-EXPERIMENTAL-0.1"
report={"schema":"rdte.independent-arm-version-query/1","claim_ceiling":"SOURCE_BUILT_DIAGNOSTIC_FIXTURE_ONLY","native_driver_executed":False,"original_firmware_executed":False,"original_equivalence_proven":False,"firmware_replaced":False,"physical_device_or_rf":False,"f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def build(root):
    root=Path(root)
    obj=root/"version.o"
    elf=root/"version.elf"
    binary=root/"version.bin"
    for cmd in (["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(obj),str(HERE/"version_query.S")],
                ["arm-none-eabi-ld","-Ttext=0x10000","-e","cre_version_query","-o",str(elf),str(obj)],
                ["arm-none-eabi-objcopy","-O","binary",str(elf),str(binary)]):
        subprocess.run(cmd,check=True,timeout=30,capture_output=True)
    return binary.read_bytes()

def trial(code,request,actual_size,expected_success,*,offset=16):
    assert 0<=offset<=32 and len(request)==SIZE
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(BASE,4096)
    u.mem_write(BASE,code)
    u.mem_protect(BASE,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(BUFFER,4096,UC_PROT_READ|UC_PROT_WRITE)
    p=BUFFER+offset
    before=b"\xa5"*4096
    u.mem_write(BUFFER,before)
    u.mem_write(p,request)
    before=bytes(u.mem_read(BUFFER,4096))
    writes=[]
    def hook(uc,access,address,size,value,user):
        writes.append((address,size))
    u.hook_add(UC_HOOK_MEM_WRITE,hook)
    u.reg_write(UC_ARM_REG_R0,p)
    u.reg_write(UC_ARM_REG_R1,actual_size)
    u.reg_write(UC_ARM_REG_LR,STOP)
    u.emu_start(BASE,STOP,timeout=500000,count=1000)
    assert u.reg_read(UC_ARM_REG_PC)==STOP
    status=u.reg_read(UC_ARM_REG_R0)
    after=bytes(u.mem_read(BUFFER,4096))
    if expected_success:
        expected=bytearray(request)
        expected[1]=0x80
        expected[9:]=VERSION+b"\0"*(128-len(VERSION))
        assert status==0 and after[offset:offset+SIZE]==bytes(expected)
        assert before[:offset]==after[:offset] and before[offset+SIZE:]==after[offset+SIZE:]
        assert all(size==1 and (addr==p+1 or p+9<=addr<p+SIZE) for addr,size in writes)
    else:
        assert status==0xffffffff and before==after and not writes
    return {"success":expected_success,"write_count":len(writes),"guard_bytes_intact":True}

def request(seq=0,selector=0,fill=0):
    return struct.pack("<HHHHB",0x97,SIZE,seq,0,selector)+bytes([fill])*128

def main():
    assert __version__=="2.1.4"
    raw=(HERE/"source_facts.json").read_bytes()
    facts=json.loads(raw)["command"]["facts"]
    assert facts=={"command":151,"response_flag":32768,"success":0,"header_size":8,"version_bytes":128,"selector_bytes":1,"wire_size":137}
    report["source_manifest_sha256"]=hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        x=build(a);y=build(b)
    assert x==y and 0<len(x)<4096
    report["binary_size"]=len(x)
    report["binary_sha256"]=hashlib.sha256(x).hexdigest()
    report["reproducible_build"]=True
    for seq in (0,1,65535):
        for fill in (0,255):
            q=request(seq,fill=fill)
            a=trial(x,q,SIZE,True,offset=16)
            b=trial(x,q,SIZE,True,offset=17)
            assert a==b
            report["cases"].append({"case":"version_query","sequence":seq,"input_fill":fill,"replicates":2,**a})
    q=request()
    for name,i,v in (("bad_command",0,0x98),("response_as_request",1,0x80),("bad_size_low",2,136),("bad_size_high",3,1),("bad_result_low",6,1),("bad_result_high",7,1),("unsupported_selector",8,1)):
        z=bytearray(q);z[i]=v
        report["cases"].append({"case":name,**trial(x,bytes(z),SIZE,False)})
    for n in (0,136,138,65535):
        report["cases"].append({"case":"bad_actual_size","size":n,**trial(x,q,n,False)})
    assert len(report["cases"])==17
    report["verdict"]="PASS_INDEPENDENT_ARM_DIAGNOSTIC_ONLY"

try: main()
except Exception as ex:
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
    report["verdict"]="BLOCKED_OR_FALSIFIED"
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
