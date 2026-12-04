#!/usr/bin/env python3
"""Independent ARM Linux client / ARM firmware emulator integration, offline only."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_MEM_WRITE, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC, UC_ARM_REG_SP

HERE=Path(__file__).parent
DONOR=Path("donor-command/qualification/cre_wrt_r23_wave4")
START=Path("donor-start/qualification/cre_wrt_r23_wave6")
OUT=Path("out-host-integration"); OUT.mkdir(exist_ok=True)
BASE,STATE,STACK,BUFFER=0x10000,0x20000,0x30000,0x40000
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
report={"schema":"rdte.arm-linux-host-offline-diagnostic/1",
        "claim_ceiling":"SOURCE_BUILT_ARM_LINUX_USERSPACE_AND_SYNTHETIC_ARM_FIRMWARE_ONLY",
        "native_driver_executed":False,"original_firmware_executed":False,
        "firmware_replaced":False,"radio_loader_compatible":False,
        "physical_device_or_rf":False,"f3_accepted":False,"cases":[],"verdict":"NOT_RUN"}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cmd(args,**kw):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=60,**kw)

def build_firmware(d):
    ld=d/"fixture.ld";ld.write_text(LINKER)
    a,b,e,raw=d/"start.o",d/"query.o",d/"fixture.elf",d/"fixture.bin"
    for src,o in ((START/"startup.S",a),(DONOR/"version_query.S",b)):
        cmd(["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(o),str(src)])
    cmd(["arm-none-eabi-ld","-T",str(ld),"-o",str(e),str(a),str(b)])
    cmd(["arm-none-eabi-objcopy","-O","binary",str(e),str(raw)])
    syms={}
    for line in cmd(["arm-none-eabi-nm","-n",str(e)]).decode().splitlines():
        p=line.split()
        if len(p)==3 and p[2] in ("fixture_start","fixture_done","fixture_state"):
            syms[p[2]]=int(p[0],16)
    code=raw.read_bytes()
    assert len(code)==264 and sha(code)=="0c544f43fbe43e82e37fe434b79884a2de7a82d33882890b2bcaa6ac082fc010"
    assert syms["fixture_start"]==BASE and syms["fixture_state"]==STATE
    return code,syms["fixture_done"]

def firmware(code,done,request):
    assert len(request)==256 and struct.unpack_from("<HH",request)==(141,1)
    assert request[141:]==bytes(115)
    p=BUFFER+17
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(BASE,4096);u.mem_write(BASE,code);u.mem_protect(BASE,4096,UC_PROT_READ|UC_PROT_EXEC)
    for addr in (STATE,STACK,BUFFER):
        u.mem_map(addr,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_write(addr,b"\xa5"*4096)
    u.mem_write(p,request[4:141])
    before=bytes(u.mem_read(BUFFER,4096));writes=[]
    u.hook_add(UC_HOOK_MEM_WRITE,lambda uc,a,addr,n,value,user:writes.append((addr,n)))
    u.reg_write(UC_ARM_REG_R0,p);u.reg_write(UC_ARM_REG_R1,137)
    u.emu_start(BASE,done,timeout=500000,count=1500)
    assert u.reg_read(UC_ARM_REG_PC)==done and u.reg_read(UC_ARM_REG_SP)==STACK+4096
    assert bytes(u.mem_read(STATE,16))==struct.pack("<IIII",1,0,0,0)
    after=bytes(u.mem_read(BUFFER,4096))
    assert before[:17]==after[:17] and before[154:]==after[154:]
    assert all(STATE<=a and a+n<=STATE+16 or STACK<=a and a+n<=STACK+4096 or p<=a and a+n<=p+137 for a,n in writes)
    return request[:4]+after[17:154]+bytes(115)

def client(path,mode,seq,buf=b""):
    return subprocess.run(["qemu-arm","-cpu","cortex-a9",str(path),mode,str(seq)],input=buf,capture_output=True,timeout=15)

def main():
    assert __version__=="2.1.4"
    assert cmd(["git","-C","donor-command","rev-parse","HEAD"]).decode().strip()=="0c74d6cf812625f0b961f5fa87189d672ae37d03"
    assert cmd(["git","-C","donor-start","rev-parse","HEAD"]).decode().strip()=="5e13176afc7c7f714d1286d26b20680550ac840f"
    assert sha((DONOR/"source_facts.json").read_bytes())=="53af70bba10a536829fe58f4459389a4cfdb97f6b7a30869f4bf183b885782aa"
    report["go_version"]=cmd(["go","version"]).decode().strip()
    report["qemu_version"]=cmd(["qemu-arm","--version"]).decode().splitlines()[0]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); host=d/"host-arm"
        env=dict(os.environ,GOOS="linux",GOARCH="arm",GOARM="7",CGO_ENABLED="0",GO111MODULE="off",GOWORK="off",GOTOOLCHAIN="local",GOPROXY="off")
        # No downloaded Go dependencies.
        subprocess.run(["go","build","-trimpath","-ldflags=-buildid=","-o",str(host),str(HERE/"host_diag.go")],env=env,check=True,timeout=150)
        data=host.read_bytes()
        assert data[:6]==b"\x7fELF\x01\x01" and struct.unpack_from("<H",data,18)[0]==40
        report.update({"arm_host_sha256":sha(data),"arm_host_size":len(data),"host_elf_machine":"EM_ARM"})
        code,done=build_firmware(d);report["firmware_fixture_sha256"]=sha(code)
        for seq in (0,1,32768,65535):
            q=client(host,"request",seq)
            assert q.returncode==0 and len(q.stdout)==256
            assert q.stdout==struct.pack("<HHHHHHB",141,1,0x97,137,seq,0,0)+bytes(243)
            answer=firmware(code,done,q.stdout)
            expected=struct.pack("<HHHHHHB",141,1,0x8097,137,seq,0,0)+VERSION.ljust(128,b"\0")+bytes(115)
            assert answer==expected
            v=client(host,"verify",seq,answer)
            assert v.returncode==0 and v.stdout==b"OK\n"
            report["cases"].append({"case":"qemu_arm_host_unicorn_firmware_roundtrip","sequence":seq,"outcome":"COMPLETE"})
        q=client(host,"request",7); good=firmware(code,done,q.stdout)
        failures=[("truncated",good[:-1]),("oversized",good+b"\0")]
        for name,offset,value in (("bad_outer_length",0,140),("bad_type",2,3),("bad_response_bit",5,0),("bad_sequence",8,8),("bad_status",10,1),("bad_selector",12,1),("bad_version",13,ord("X")),("bad_padding",255,1)):
            b=bytearray(good);b[offset]=value;failures.append((name,bytes(b)))
        for name,buf in failures:
            v=client(host,"verify",7,buf)
            assert v.returncode==2 and not v.stdout
            report["cases"].append({"case":name,"outcome":"REFUSED"})
        for seq in ("-1","65536","not-a-number"):
            q=client(host,"request",seq)
            assert q.returncode==2 and not q.stdout
            report["cases"].append({"case":"invalid_sequence_argument","outcome":"REFUSED"})
    assert len(report["cases"])==17 and sum(x["outcome"]=="COMPLETE" for x in report["cases"])==4
    report["verdict"]="PASS_ARM_LINUX_HOST_AND_INDEPENDENT_FIRMWARE_OFFLINE"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
