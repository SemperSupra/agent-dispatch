#!/usr/bin/env python3
"""Execute ACTUAL pinned 88W8964 ARM BBP helpers in Unicorn, no physical RF.

Bounded firmware downloader reconstruction and target-instruction tests for
recovered MMIO helpers 0x7bf0 (read) / 0x7c14 (write). The first experiment
MUST fail closed on unsupported register mapping or unknown call semantics.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from urllib.request import Request,urlopen

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE
from unicorn import UC_HOOK_MEM_READ_UNMAPPED,UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC

PIN="db97edf20fadea2617805006f5230665fadc6a8c"
URL=f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/bin/firmware/88W8964.bin"
EXPECTED_SHA="ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
EXPECTED_SIZE=451040
MMIO_BASE=0xA0004000
MMIO_REG=0xA000420C
STACK=0x80000000
STOP=0xF0000000
OUTPUT=Path(os.getenv("CRE_BBP_EVIDENCE","/tmp/cre-wrt-r09-bbp"))
OUTPUT.mkdir(parents=True,exist_ok=True)
evidence={"schema":"cre-w8964-real-instruction-bbp-r09-v1",
          "source":{"url":URL,"sha256_expected":EXPECTED_SHA,"size_expected":EXPECTED_SIZE,
                    "source_revision":PIN},
          "claim_ceiling":"BOUNDED_ACTUAL_W8964_HELPER_INSTRUCTION_REHOST_ONLY",
          "physical_hardware":False,"rf":False,"firmware_flash":False,
          "native_cre_runtime_connected":False,"verdict":"NOT_RUN","experiments":[]}

def obtain():
    with urlopen(Request(URL,headers={"User-Agent":"CRE-WRT-R09-public-bbp/1"}),timeout=50) as stream:
        blob=stream.read(EXPECTED_SIZE+1)
    actual=hashlib.sha256(blob).hexdigest()
    if len(blob)!=EXPECTED_SIZE or actual!=EXPECTED_SHA:
        raise RuntimeError("firmware source identity mismatch")
    return blob

def records(blob):
    pos=0; chunks=[]; nload=0; nend=0
    while pos < len(blob):
        if pos+16>len(blob): raise RuntimeError("truncated firmware record")
        typ,addr,size,checksum=struct.unpack_from("<IIII",blob,pos)
        if typ==4:
            pos+=16;nend+=1
            if pos!=len(blob) or nend!=1: raise RuntimeError("unexpected terminal record position")
            break
        if typ!=1 or size<4 or pos+16+size>len(blob):
            raise RuntimeError("invalid downloader record type/size")
        payload=blob[pos+16:pos+16+size-4]
        chunks.append((addr,payload))
        nload+=1;pos+=16+size
    if pos!=len(blob) or nload!=855 or nend!=1:
        raise RuntimeError("unexpected downloader record count")
    # Reproduce the two accepted independent load ranges, not the header framing.
    pages={}
    for addr,payload in chunks:
        if addr not in range(0,0x59219) and not (0xD4800000<=addr<0xD4810CEC):
            raise RuntimeError("unrecognized firmware load address")
        pages[addr]=payload
    evidence["firmware_records"]={"load_records":nload,"end_records":nend,"length":len(blob),
                                  "reconstructed_payload_bytes":sum(len(p) for _,p in chunks)}
    return chunks

def simulate(chunks,entry,index,value,initial,label):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(0,0x60000)
    u.mem_map(0xD4800000,0x20000)
    u.mem_map(STACK,0x10000)
    u.mem_map(MMIO_BASE,0x1000)
    u.mem_map(STOP,0x1000)
    for a,p in chunks:
        u.mem_write(a,p)
    u.mem_write(MMIO_REG,initial.to_bytes(4,"little"))
    u.reg_write(UC_ARM_REG_R0,index)
    u.reg_write(UC_ARM_REG_R1,value)
    u.reg_write(UC_ARM_REG_R2,0)
    u.reg_write(UC_ARM_REG_R3,0)
    u.reg_write(UC_ARM_REG_SP,STACK+0x8000)
    u.reg_write(UC_ARM_REG_LR,STOP)
    insns=[];accesses=[];unknown=[];denials=[]
    def instruction(u,address,size,_):
        if len(insns)<16:
            insns.append(hex(address))
    def memory(u,access,address,size,value,_):
        if MMIO_BASE<=address<MMIO_BASE+0x1000:
            op="write" if access==UC_MEM_WRITE else "read"
            if address!=MMIO_REG or size!=4:
                denials.append({"address":hex(address),"size":size,
                                "type":op,"reason":"NOT_ADMITTED_MMIO"})
                # A mapped Unicorn memory page is not a blanket permission grant.
                # Fail closed before a register becomes an observed successful effect.
                u.emu_stop()
                return
            accesses.append({"address":hex(address),"size":size,
                            "type":op,
                            "value":value if access==UC_MEM_WRITE else None})
    def invalid(u,access,address,size,value,_):
        unknown.append({"address":hex(address),"size":size,"access":access})
        return False # Never invent unknown peripheral read responses.
    u.hook_add(UC_HOOK_CODE,instruction)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,invalid)
    failed=None
    try:
        u.emu_start(entry,STOP,timeout=1_500_000,count=750)
    except Exception as ex:
        failed={"type":type(ex).__name__,"detail":str(ex)[:230]}
    result={"name":label,"entry":hex(entry),"r0_input":hex(index),
            "r1_input":hex(value),"initial_mmio":hex(initial),
            "r0_final":hex(u.reg_read(UC_ARM_REG_R0)),
            "r1_final":hex(u.reg_read(UC_ARM_REG_R1)),
            "pc_final":hex(u.reg_read(UC_ARM_REG_PC)),
            "mmio_final":hex(int.from_bytes(u.mem_read(MMIO_REG,4),"little")),
            "first_instruction_addresses":insns,"mmio_accesses":accesses[:30],
            "unmapped_accesses":unknown[:15],
            "denied_mmio":denials[:15],
            "error":failed,"returned_to_sentinel":u.reg_read(UC_ARM_REG_PC)==STOP}
    evidence["experiments"].append(result)
    return result

try:
    from unicorn import __version__ as unicorn_version
    evidence["unicorn_version"]=unicorn_version
    if unicorn_version!="2.1.4":raise RuntimeError("unqualified Unicorn version")
    fw=obtain()
    chunks=records(fw)
    if struct.unpack_from("<I",chunks[0][1],0)[0]!=0xE59FF520:
        raise RuntimeError("ARM vector signature differs from accepted recovered image")
    r1=simulate(chunks,0x7bf0,0x83,0,0x1b,"read_reg83_initial_1b")
    r2=simulate(chunks,0x7bf0,0x83,0,0x9b,"read_reg83_initial_9b")
    w=simulate(chunks,0x7c14,0x83,0x9b,0x1b,"write_reg83_9b")
    denied_r=simulate(chunks,0x7bf0,0x82,0,0x1b,"deny_nearby_register_read")
    denied_w=simulate(chunks,0x7c14,0x82,0x9b,0x1b,"deny_nearby_register_write")
    unmapped=simulate(chunks,0x7bf0,0x400,0,0x1b,"deny_unmapped_register_read")
    # This acceptance cannot be met by a synthetic semantic model. Actual target
    # instructions must reach the genuine physical-address MMIO window.
    ready=(all(x["returned_to_sentinel"] and x["error"] is None for x in (r1,r2,w))
        and r1["r0_final"]=="0x1b" and r2["r0_final"]=="0x9b"
        and w["mmio_final"]=="0x9b"
        and all(any(m["address"]==hex(MMIO_REG) and m["type"]=="read" for m in x["mmio_accesses"]) for x in (r1,r2))
        and any(m["address"]==hex(MMIO_REG) and m["type"]=="write" and m["value"]==0x9b for m in w["mmio_accesses"])
        and all(not x["denied_mmio"] and not x["unmapped_accesses"] for x in (r1,r2,w))
        and all(len(x["denied_mmio"])==1 and not x["returned_to_sentinel"]
                and x["mmio_final"]=="0x1b" and not x["mmio_accesses"]
                for x in (denied_r,denied_w))
        and not unmapped["returned_to_sentinel"] and unmapped["mmio_final"]=="0x1b"
        and len(unmapped["unmapped_accesses"])>=1 and not unmapped["mmio_accesses"])
    evidence["claim_ceiling"]="REAL_W8964_HELPER_MMIO_AND_DENIAL_HOOK_ONLY"
    evidence["verdict"]="PASS_REAL_W8964_BBP_MMIO_ADMISSION_ONLY" if ready else "FAIL_MMIO_ADMISSION_NEEDS_DIAGNOSIS"
except Exception as exc:
    evidence["verdict"]="BLOCKED"
    evidence["error"]={"type":type(exc).__name__,"detail":str(exc)[:500]}
finally:
    (OUTPUT/"bbp-instruction-evidence.json").write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":evidence["verdict"],"experiments":[{
    "name":x["name"],"pc":x["pc_final"],"r0":x["r0_final"],"mmio":x["mmio_final"],
    "accesses":x["mmio_accesses"][:4],"denials":x["denied_mmio"][:3], "unmapped":x["unmapped_accesses"][:3],"error":x["error"]}
    for x in evidence["experiments"]],"error":evidence.get("error")}))
sys.exit(0 if evidence["verdict"]=="PASS_REAL_W8964_BBP_MMIO_ADMISSION_ONLY" else 1)
