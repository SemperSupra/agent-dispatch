#!/usr/bin/env python3
"""Integrate an independently authored diagnostic with a synthetic SDIO envelope.

Consumes immutable public donor commits and their previously qualified facts.
No vendor firmware, native driver, device access, or hardware effects.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR, UC_ARM_REG_PC

COMMAND=Path("donor-command/qualification/cre_wrt_r23_wave4")
TRANSPORT=Path("donor-transport/qualification/cre_wrt_r23_wave3_envelope")
OUT=Path("out-integrated-diagnostic")
OUT.mkdir(exist_ok=True)
BASE, STOP, BUFFER=0x10000,0x20000,0x30000
SIZE=137
VERSION=b"RDTE-EXPERIMENTAL-0.1"
report={"schema":"rdte.offline-integrated-diagnostic/1",
        "claim_ceiling":"SOURCE_BUILT_ARM_DIAGNOSTIC_WITH_SYNTHETIC_SDIO_ENVELOPE_ONLY",
        "native_driver_executed":False,"original_firmware_executed":False,
        "original_equivalence_proven":False,"firmware_replaced":False,
        "physical_device_or_rf":False,"f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def verified(path,digest):
    raw=path.read_bytes()
    if sha(raw)!=digest:
        raise ValueError("donor identity mismatch: "+path.name)
    return json.loads(raw)

def build():
    with tempfile.TemporaryDirectory() as d:
        d=Path(d)
        obj,elf,binfile=d/"version.o",d/"version.elf",d/"version.bin"
        for cmd in (["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(obj),str(COMMAND/"version_query.S")],
                    ["arm-none-eabi-ld","-Ttext=0x10000","-e","cre_version_query","-o",str(elf),str(obj)],
                    ["arm-none-eabi-objcopy","-O","binary",str(elf),str(binfile)]):
            subprocess.run(cmd,check=True,timeout=30,capture_output=True)
        return binfile.read_bytes()

def make_envelope(kind,payload,f):
    n=f["header_size"]+len(payload)
    if kind not in f["types"] or not f["header_size"]<n<=f["host_upload_size"]:
        raise ValueError("ENVELOPE")
    return struct.pack("<HH",n,kind)+payload+b"\0"*((-n)%f["block_size"])

def parse_envelope(frame,f):
    if len(frame)<f["header_size"] or len(frame)%f["block_size"]:
        raise ValueError("TRANSFER_SIZE")
    n,kind=struct.unpack_from("<HH",frame)
    if kind not in f["types"] or not f["header_size"]<n<=min(len(frame),f["host_upload_size"]):
        raise ValueError("ENVELOPE")
    if len(frame)!=((n+f["block_size"]-1)//f["block_size"])*f["block_size"]:
        raise ValueError("BLOCK_COUNT")
    if any(frame[n:]):
        raise ValueError("FIXTURE_PADDING")
    return kind,frame[f["header_size"]:n]

def command_request(seq,fill=0):
    return struct.pack("<HHHHB",0x97,SIZE,seq,0,0)+bytes([fill])*128

def execute(code,payload):
    # Only the independently authored service runs; no vendor code or MMIO.
    assert len(payload)==SIZE
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(BASE,4096)
    u.mem_write(BASE,code)
    u.mem_protect(BASE,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(BUFFER,4096,UC_PROT_READ|UC_PROT_WRITE)
    p=BUFFER+17
    u.mem_write(BUFFER,b"\xa5"*4096)
    u.mem_write(p,payload)
    before=bytes(u.mem_read(BUFFER,4096))
    writes=[]
    u.hook_add(UC_HOOK_MEM_WRITE,lambda uc,a,addr,n,value,user:writes.append((addr,n)))
    u.reg_write(UC_ARM_REG_R0,p)
    u.reg_write(UC_ARM_REG_R1,SIZE)
    u.reg_write(UC_ARM_REG_LR,STOP)
    u.emu_start(BASE,STOP,timeout=500000,count=1000)
    assert u.reg_read(UC_ARM_REG_PC)==STOP
    status=u.reg_read(UC_ARM_REG_R0)
    after=bytes(u.mem_read(BUFFER,4096))
    assert before[:17]==after[:17] and before[17+SIZE:]==after[17+SIZE:]
    if status:
        assert status==0xffffffff and before==after and not writes
        return None,0
    assert all(n==1 and (addr==p+1 or p+9<=addr<p+SIZE) for addr,n in writes)
    return after[17:17+SIZE],len(writes)

def validate_response(frame,f,seq):
    kind,payload=parse_envelope(frame,f)
    if kind!=1 or len(payload)!=SIZE:
        raise ValueError("RESPONSE_SHAPE")
    cmd,n,observed,result,selector=struct.unpack_from("<HHHHB",payload)
    if (cmd,n,observed,result,selector)!=(0x8097,SIZE,seq,0,0):
        raise ValueError("RESPONSE_IDENTITY")
    if payload[9:]!=VERSION+b"\0"*(128-len(VERSION)):
        raise ValueError("RESPONSE_CONTENT")
    return payload

def service(frame,f,code):
    kind,payload=parse_envelope(frame,f)
    if kind!=1 or len(payload)!=SIZE:
        return "HOST_REFUSED",None,0
    response,writes=execute(code,payload)
    if response is None:
        return "SERVICE_REFUSED",None,writes
    return "COMPLETE",make_envelope(1,response,f),writes

def main():
    assert __version__=="2.1.4"
    a=verified(COMMAND/"source_facts.json","53af70bba10a536829fe58f4459389a4cfdb97f6b7a30869f4bf183b885782aa")
    b=verified(TRANSPORT/"source_facts.json","95caa6cba1dbbbc51dfd97df2a09ed2016311d5e4e3e8ccd4b565774f3417303")
    assert a["command"]["facts"]=={"command":151,"response_flag":32768,"success":0,"header_size":8,"version_bytes":128,"selector_bytes":1,"wire_size":137}
    f=b["facts"]
    assert (f["block_size"],f["header_size"],f["host_upload_size"],f["types"])==(256,4,2312,[0,1,3])
    code=build()
    assert len(code)==196 and sha(code)=="693b3b35cd3f14b791e622d98e34aeceddb2d70a4c44208922799df1b455812f"
    report["binary_sha256"]=sha(code)
    report["command_donor_commit"]="0c74d6cf812625f0b961f5fa87189d672ae37d03"
    report["transport_donor_commit"]="9d0f6f836a0b8854c007f3089d537ce192d3b743"
    report["source_manifest_verified"]=True
    for seq in (0,1,65535):
        for fill in (0,255):
            request=make_envelope(1,command_request(seq,fill),f)
            snapshot=bytes(request)
            outcome,answer,writes=service(request,f,code)
            assert outcome=="COMPLETE" and writes>0
            validate_response(answer,f,seq)
            repeat=service(request,f,code)
            assert repeat==(outcome,answer,writes) and request==snapshot
            report["cases"].append({"case":"roundtrip_repeat","sequence":seq,"fill":fill,"outcome":outcome,"replicates":2})
    good=make_envelope(1,command_request(7),f)
    for name,frame in (("truncated",good[:-1]),("extra_block",good+b"\0"*256),("bad_padding",good[:-1]+b"x")):
        try:
            service(frame,f,code)
        except ValueError:
            report["cases"].append({"case":name,"outcome":"HOST_REFUSED"})
        else:
            raise AssertionError("malformed envelope admitted")
    for name,frame in (("data_type",make_envelope(0,command_request(7),f)),
                       ("event_type",make_envelope(3,command_request(7),f)),
                       ("short_command",make_envelope(1,command_request(7)[:-1],f))):
        assert service(frame,f,code)==("HOST_REFUSED",None,0)
        report["cases"].append({"case":name,"outcome":"HOST_REFUSED"})
    for name,offset,value in (("unknown_command",0,0x98),("response_as_request",1,0x80),("bad_inner_size",2,136),("unsupported_selector",8,1)):
        payload=bytearray(command_request(7))
        payload[offset]=value
        assert service(make_envelope(1,bytes(payload),f),f,code)==("SERVICE_REFUSED",None,0)
        report["cases"].append({"case":name,"outcome":"SERVICE_REFUSED"})
    status,answer,_=service(good,f,code)
    assert status=="COMPLETE"
    for name,offset,value in (("wrong_sequence",8,8),("missing_response_flag",5,0),("wrong_command",4,0x98),("bad_version",13,ord("X"))):
        changed=bytearray(answer)
        changed[offset]=value
        try:
            validate_response(bytes(changed),f,7)
        except ValueError:
            report["cases"].append({"case":name,"outcome":"RESPONSE_REFUSED"})
        else:
            raise AssertionError("incorrect response accepted")
    assert len(report["cases"])==20 and sum(c["outcome"]=="COMPLETE" for c in report["cases"])==6
    report["verdict"]="PASS_SOURCE_BUILT_DIAGNOSTIC_IN_SYNTHETIC_TRANSPORT"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
