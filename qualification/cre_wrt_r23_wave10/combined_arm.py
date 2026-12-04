#!/usr/bin/env python3
"""Actual offline execution of the independent ARM runtime composition.

No vendor code, native driver, peripheral model, network or device interface.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_MEM_WRITE, __version__
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE=Path(__file__).parent
OUT=Path("out-combined-arm");OUT.mkdir(exist_ok=True)
CODE,STATE,STATE2,ARENA,OTHER,REQ,CFG,OUTPUT,STACK,STOP=0x10000,0x20010,0x21010,0x31000,0x51000,0x70011,0x71011,0x72010,0x80000,0x90000
USED=29136; CAP=65536
LENGTHS=(11136,4016,4096,4592,1248,4048)
report={"schema":"rdte.independent-combined-arm-runtime/1","verdict":"NOT_RUN",
        "claim_ceiling":"INDEPENDENT_FREESTANDING_ARM_RUNTIME_PREVIEW_ONLY",
        "original_firmware_executed":False,"native_driver_executed":False,
        "actual_hostcmd_response_generated":False,"firmware_replaced":False,
        "physical_device_accessed":False,"radio_loader_compatible":False,"f3_accepted":False,"f4_accepted":False,
        "cases":[]}

def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(args):return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=60)
def build(d):
    c,a,e,b=d/"service.o",d/"preview.o",d/"service.elf",d/"service.bin"
    cmd(["clang","--target=armv7-none-eabi","-mcpu=cortex-a9","-marm","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-unwind-tables","-fno-asynchronous-unwind-tables","-std=c11","-O2","-Wall","-Wextra","-Werror","-c",str(HERE/"runtime_service.c"),"-o",str(c)])
    cmd(["clang","--target=armv7-none-eabi","-mcpu=cortex-a9","-c",str(HERE/"hw_spec_preview.S"),"-o",str(a)])
    cmd(["ld.lld","-m","armelf","-T",str(HERE/"runtime_service.ld"),str(c),str(a),"-o",str(e)])
    cmd(["llvm-objcopy","-O","binary",str(e),str(b)])
    syms={}
    for line in cmd(["llvm-nm","-n",str(e)]).decode().splitlines():
        p=line.split()
        if len(p)==3 and p[2] in ("rdte_arena_init","rdte_runtime_preview","hw_spec_preview"):syms[p[2]]=int(p[0],16)
    assert len(syms)==3
    assert not cmd(["llvm-nm","-u",str(e)]).strip()
    code=b.read_bytes()
    assert 0<len(code)<4096 and all(CODE<=v<CODE+len(code) for v in syms.values())
    return code,e.read_bytes(),syms

class Fixture:
    def __init__(self,code,syms):
        self.syms=syms
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
        u=self.u
        u.mem_map(CODE,4096);u.mem_write(CODE,code);u.mem_protect(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
        self.ranges=((0x20000,4096),(0x21000,4096),(0x30000,0x12000),(0x50000,0x12000),(0x70000,4096),(0x71000,4096),(0x72000,4096))
        for a,n in self.ranges:u.mem_map(a,n);u.mem_write(a,b"\xa5"*n)
        for a in (STATE,STATE2):u.mem_write(a,bytes(64))
        u.mem_map(STACK,0x4000);u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
        self.q=bytearray(120);struct.pack_into("<HHBBH",self.q,0,3,120,7,0,0);self.q[14:20]=b"\xff"*6
        self.cfg=bytes((1,2,0,0,0,0,1,0,0,0,1,0))
        self.load_inputs()
        self.writes=[]
        u.hook_add(UC_HOOK_MEM_WRITE,lambda uc,a,addr,n,value,user:self.writes.append((addr,n)))
    def load_inputs(self):
        for addr,page,data in ((REQ,0x70000,self.q),(CFG,0x71000,self.cfg)):
            self.u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_WRITE)
            self.u.mem_write(addr,bytes(data))
            self.u.mem_protect(page,4096,UC_PROT_READ)
    def snap(self):
        return {a:bytes(self.u.mem_read(a,n)) for a,n in self.ranges}
    def call(self,name,args):
        sp=STACK+0x3f00
        self.u.mem_write(sp,struct.pack("<"+"I"*max(0,len(args)-4),*args[4:])) if len(args)>4 else None
        for r,v in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),(args+[0]*4)[:4]):self.u.reg_write(r,v)
        self.u.reg_write(UC_ARM_REG_SP,sp);self.u.reg_write(UC_ARM_REG_LR,STOP)
        self.writes.clear()
        self.u.emu_start(self.syms[name],STOP,timeout=4000000,count=2000000)
        assert self.u.reg_read(UC_ARM_REG_PC)==STOP and self.u.reg_read(UC_ARM_REG_SP)==sp
        return struct.unpack("<i",struct.pack("<I",self.u.reg_read(UC_ARM_REG_R0)))[0]
    def guard(self,allowed=()):
        for a,n in self.writes:
            assert STACK<=a and a+n<=STACK+0x4000 or any(lo<=a and a+n<=hi for lo,hi in allowed)
    def state(self,s,a,cap):
        off=[];total=0
        for n in LENGTHS:off.append(total);total+=n
        assert bytes(self.u.mem_read(s,64))==struct.pack("<16I",a,cap,USED,0x52444131,*off,*LENGTHS)
    def init(self,s=STATE,a=ARENA,cap=CAP,expected=0):
        before=self.snap()
        assert self.call("rdte_arena_init",[s,a,cap])==expected
        if expected==0:
            self.guard(((s,s+64),(a,a+USED)))
            self.state(s,a,cap)
            assert bytes(self.u.mem_read(a,USED))==bytes(USED)
            after=self.snap()
            for base,data in before.items():
                target=bytearray(data)
                if base<=s and s+64<=base+len(data):target[s-base:s-base+64]=after[base][s-base:s-base+64]
                if base<=a and a+USED<=base+len(data):target[a-base:a-base+USED]=bytes(USED)
                assert bytes(target)==after[base]
        else:
            self.guard();assert self.snap()==before
    def preview(self,expected=1,**kw):
        d=dict(s=STATE,a=ARENA,cap=CAP,q=REQ,ql=120,c=CFG,cl=12,o=OUTPUT,ol=16);d.update(kw)
        before=self.snap()
        assert self.call("rdte_runtime_preview",list(d.values()))==expected
        after=self.snap()
        if expected==1:
            self.guard(((d["o"],d["o"]+16),))
            assert bytes(self.u.mem_read(d["o"],16))==b"PVW1"+self.cfg
            for base,data in before.items():
                target=bytearray(data)
                if base<=d["o"] and d["o"]+16<=base+len(data):target[d["o"]-base:d["o"]-base+16]=b"PVW1"+self.cfg
                assert bytes(target)==after[base]
        else:
            self.guard();assert after==before

def main():
    assert __version__=="2.1.4"
    report["compiler"]=cmd(["clang","--version"]).decode().splitlines()[0]
    report["source_sha256"]={p:sha((HERE/p).read_bytes()) for p in ("runtime_arena.c","runtime_service.c","runtime_service.ld","hw_spec_preview.S")}
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        x,e,s=build(Path(a));y,f,t=build(Path(b))
    assert x==y and e==f and s==t
    report.update({"payload_bytes":len(x),"payload_sha256":sha(x),"elf_sha256":sha(e),"elf_bytes":len(e),"reproducible_build":True})
    def case(name,fn):
        fixture=Fixture(x,s);fn(fixture);report["cases"].append({"case":name,"passed":True})
    case("cold_preview_refused",lambda z:z.preview(-2))
    case("exact_capacity_init",lambda z:z.init(cap=USED))
    case("max_capacity_init",lambda z:z.init())
    for name,kw in (("too_small",{"cap":USED-1}),("too_large",{"cap":CAP+1}),("misaligned",{"a":ARENA+1}),("null_state",{"s":0}),("null_arena",{"a":0}),("state_alias",{"s":ARENA})):
        result=-2 if name.startswith("too_") else -3 if name=="state_alias" else -1
        case("arena_"+name,lambda z,k=kw,r=result:z.init(expected=r,**k))
    def repeats(z):
        z.init();z.u.mem_write(ARENA+7,b"\x42");z.init(expected=1);z.preview();z.preview()
        assert bytes(z.u.mem_read(ARENA+7,1))==b"\x42"
    case("initialize_preview_repeat",repeats)
    for name,kw in (("bad_request_length",{"ql":119}),("bad_config_length",{"cl":11}),("bad_output_length",{"ol":15}),("null_request",{"q":0}),("output_alias_request",{"o":REQ}),("output_alias_arena",{"o":ARENA}),("output_alias_state",{"o":STATE}),("config_alias_request",{"c":REQ+8})):
        def test(z,k=kw):z.init();z.preview(-1,**k)
        case(name,test)
    def wrong_request(z):
        z.init();z.q[0]=4;z.load_inputs();z.preview(-3)
    case("malformed_request",wrong_request)
    def wrong_cfg(z):
        z.init();z.cfg=bytes([0])+z.cfg[1:];z.load_inputs();z.preview(-3)
    case("invalid_configuration",wrong_cfg)
    def corrupt(z):
        z.init();z.u.mem_write(STATE+16,b"\x01");z.preview(-2)
    case("corrupt_state",corrupt)
    def separate(z):
        z.init();z.init(s=STATE2,a=OTHER);z.u.mem_write(ARENA+7,b"\x42")
        z.preview(s=STATE2,a=OTHER);assert bytes(z.u.mem_read(ARENA+7,1))==b"\x42" and bytes(z.u.mem_read(OTHER+7,1))==b"\x00"
    case("two_runtime_instances",separate)
    assert len(report["cases"])==22
    report["verdict"]="PASS_COMBINED_ARM_RUNTIME_PREVIEW"

try:main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
