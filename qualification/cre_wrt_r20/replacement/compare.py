#!/usr/bin/env python3
"""Differential execution of original pinned W8964 functions and original ARM replacement.

Read-only public upstream firmware; only original independently authored ELF/BIN
may be retained. No replacement of real hardware, RF, calibration, or firmware flash.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from urllib.request import Request, urlopen

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE
from unicorn import UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT=Path(os.getenv("CRE_R20_OUT","/tmp/cre-wrt-r20"))
ROOT.mkdir(parents=True,exist_ok=True)
SOURCE=Path(__file__).with_name("bbp-replacement.S")
PIN="db97edf20fadea2617805006f5230665fadc6a8c"
URL=f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/bin/firmware/88W8964.bin"
FW_SHA="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
FW_SIZE=451040
ADDR=0xA000420C
PAGE=0xA0004000
STOP=0xF0000000
STACK=0x80000000
BASE=0x10000
REPORT={
 "schema":"cre.wrt.original-firmware-function-replacement/1",
 "target":"Marvell 88W8964 primary WRT3200ACM radio",
 "source_pin":PIN,"original_firmware_sha256":FW_SHA,
 "claim_ceiling":"INDEPENDENT_ORIGINAL_ARMV7_BBP_HELPER_REPLACEMENT_ONLY",
 "independently_authored_source":True,
 "original_vendor_code_copied_into_candidate":False,
 "generated_full_radio_image":False,
 "generated_bootable_firmware":False,
 "host_command_dispatch_connected":False,
 "physical_device_executed":False,
 "real_firmware_flash":False,
 "rf_or_calibration_affected":False,
 "actual_cre_runtime_connected":False,
 "cases":[],"verdict":"NOT_RUN"
}
def sha(data):
    return hashlib.sha256(data).hexdigest()
def run(cmd):
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=40)
    if p.returncode:
        raise RuntimeError("tool failed "+cmd[0]+": "+p.stderr[-300:])
    return p.stdout

def build_ours():
    obj=ROOT/"bbp-replacement.o"
    elf=ROOT/"bbp-replacement.elf"
    raw=ROOT/"bbp-replacement.bin"
    run(["arm-none-eabi-as","-mcpu=cortex-a9","-o",str(obj),str(SOURCE)])
    run(["arm-none-eabi-ld","-e","cre_bbp_read","-Ttext=0x10000","-o",str(elf),str(obj)])
    run(["arm-none-eabi-objcopy","-O","binary",str(elf),str(raw)])
    symtab=run(["arm-none-eabi-nm","-n",str(elf)])
    symbols={}
    for line in symtab.splitlines():
        m=re.fullmatch(r"([0-9A-Fa-f]{8})\s+T\s+(cre_bbp_read|cre_bbp_write)",line)
        if m:
            symbols[m.group(2)]=int(m.group(1),16)
    if set(symbols)!={"cre_bbp_read","cre_bbp_write"} or symbols["cre_bbp_read"]!=BASE:
        raise RuntimeError("source-built ARMv7 replacement ELF symbols missing")
    code=raw.read_bytes()
    if len(code)<24 or len(code)>1024:
        raise RuntimeError("unexpected source-built ARM replacement length")
    REPORT["generated_source"]={"path":"qualification/cre_wrt_r20/replacement/bbp-replacement.S",
        "sha256":sha(SOURCE.read_bytes()),"license":"Apache-2.0"}
    REPORT["source_built_artifacts"]={
        "elf_sha256":sha(elf.read_bytes()),"elf_bytes":elf.stat().st_size,
        "bin_sha256":sha(code),"bin_bytes":len(code),
        "symbols":{k:hex(v) for k,v in sorted(symbols.items())},
        "architecture":"ARMv7 Cortex-A9 little-endian",
        "distribution":"Only independently authored binary; not an OEM firmware container"}
    return code,symbols

def fetch_original():
    with urlopen(Request(URL,headers={"User-Agent":"WRT-CRE-R20-public-differential/1"}),timeout=60) as f:
        data=f.read(FW_SIZE+1)
    if len(data)!=FW_SIZE or sha(data)!=FW_SHA:
        raise RuntimeError("pinned original firmware identity mismatch")
    pos=0;blocks=[];end=0
    while pos<len(data):
        if pos+16>len(data):raise RuntimeError("truncated downloader header")
        typ,addr,size,ck=struct.unpack_from("<IIII",data,pos)
        if typ==4:
            pos+=16;end+=1
            break
        if typ!=1 or size<4 or pos+16+size>len(data):
            raise RuntimeError("unexpected downloader record")
        blocks.append((addr,data[pos+16:pos+12+size]))
        pos+=16+size
    if pos!=len(data) or len(blocks)!=855 or end!=1:
        raise RuntimeError("original firmware record identity changed")
    REPORT["source_record_count"]=855
    return blocks

def execute(variant,blocks,own,symbols,op,index,value,initial):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    if variant=="original":
        u.mem_map(0,0x60000)
        u.mem_map(0xD4800000,0x20000)
        for addr,b in blocks:u.mem_write(addr,b)
        entry=0x7bf0 if op=="read" else 0x7c14
    else:
        u.mem_map(BASE,0x1000)
        u.mem_write(BASE,own)
        entry=symbols["cre_bbp_"+op]
    u.mem_map(STACK,0x10000)
    u.mem_map(PAGE,0x1000)
    u.mem_map(STOP,0x1000)
    u.mem_write(ADDR,initial.to_bytes(4,"little"))
    for reg,field in ((UC_ARM_REG_R0,index),(UC_ARM_REG_R1,value),
                      (UC_ARM_REG_R2,0),(UC_ARM_REG_SP,STACK+0x8000),
                      (UC_ARM_REG_LR,STOP)):
        u.reg_write(reg,field)
    ins=[];effects=[];bad=[]
    def instruction(uc,a,size,user):
        if len(ins)<24:ins.append(hex(a))
    def mmio(uc,access,a,size,v,user):
        if PAGE<=a<PAGE+0x1000:
            if a!=ADDR or size!=4:
                bad.append({"address":hex(a),"operation":"write" if access==UC_MEM_WRITE else "read"})
                uc.emu_stop()
                return
            effects.append({"address":hex(a),"operation":"write" if access==UC_MEM_WRITE else "read",
                            "size":size,"write_value":v if access==UC_MEM_WRITE else None})
    def unknown(uc,access,address,size,value,user):
        bad.append({"address":hex(address),"operation":"unmapped"})
        return False
    u.hook_add(UC_HOOK_CODE,instruction)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mmio)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,unknown)
    error=None
    try:u.emu_start(entry,STOP,timeout=1500000,count=750)
    except Exception as exc:error={"type":type(exc).__name__,"detail":str(exc)[:150]}
    return {"variant":variant,"op":op,"index":hex(index),"input_value":hex(value),
            "initial_mmio":hex(initial),"return_r0":hex(u.reg_read(UC_ARM_REG_R0)),
            "final_mmio":hex(int.from_bytes(u.mem_read(ADDR,4),"little")),
            "returned":u.reg_read(UC_ARM_REG_PC)==STOP,
            "instructions":ins,"memory_events":effects,"denied_or_unmapped":bad,
            "error":error}

def assert_match(a,b,op,initial,value):
    for run in (a,b):
        if run["error"] or not run["returned"] or run["denied_or_unmapped"]:
            raise RuntimeError("firmware helper invocation failed")
        if len(run["memory_events"])!=1:
            raise RuntimeError("expected exactly one firmware MMIO event")
        event=run["memory_events"][0]
        if event["address"]!=hex(ADDR) or event["operation"]!=op:
            raise RuntimeError("MMIO event did not match true target behavior")
        if op=="write" and event["write_value"]!=value:
            raise RuntimeError("unexpected firmware MMIO written value")
    if a["return_r0"]!=b["return_r0"] or a["final_mmio"]!=b["final_mmio"]:
        raise RuntimeError("independently authored ARM behavior diverged from original")
    if a["final_mmio"]!=hex(initial if op=="read" else value):
        raise RuntimeError("unexpected effect for read/write")
    if a["return_r0"]!=hex(initial if op=="read" else 0x83):
        raise RuntimeError("unexpected observed ABI return value")

def main():
    from unicorn import __version__
    if __version__!="2.1.4":raise RuntimeError("Unicorn version drift")
    REPORT["unicorn_version"]=__version__
    own,symbols=build_ours()
    blocks=fetch_original()
    for op,val,initial in [("read",0,0x1b),("read",0,0x9b),
                           ("write",0x9b,0x1b),("write",0x4f,0x9b)]:
        original=execute("original",blocks,own,symbols,op,0x83,val,initial)
        replacement=execute("our_source",blocks,own,symbols,op,0x83,val,initial)
        assert_match(original,replacement,op,initial,val)
        REPORT["cases"].append({"case":f"{op}_value_{val:x}_initial_{initial:x}",
                                "original":original,"independent_replacement":replacement,
                                "bounded_equivalence":"PASS"})
    for op in ("read","write"):
        for index in (0x82,0x84):
            denied=execute("our_source",blocks,own,symbols,op,index,0x9b,0x1b)
            if (denied["error"] or not denied["returned"] or denied["memory_events"]
                or denied["final_mmio"]!="0x1b" or denied["return_r0"]!="0xffffffff"):
                raise RuntimeError("original replacement did not fail closed on unknown BBP index")
            REPORT["cases"].append({"case":f"deny_{op}_{index:x}",
                                    "independent_replacement":denied,
                                    "bounded_admission":"PASS"})
    REPORT["verdict"]="PASS_ORIGINAL_ARMV7_FUNCTION_REPLACEMENT_BOUNDED"
try:main()
except Exception as exc:
    REPORT["verdict"]="BLOCKED_OR_FALSIFIED"
    REPORT["error"]={"type":type(exc).__name__,"detail":str(exc)[:500]}
(ROOT/"firmware-replacement-receipt.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],"cases":len(REPORT["cases"]),
                  "our_bin":REPORT.get("source_built_artifacts",{}).get("bin_sha256"),
                  "error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_ORIGINAL_ARMV7_FUNCTION_REPLACEMENT_BOUNDED" else 1)
