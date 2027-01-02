#!/usr/bin/env python3
"""Read-only, bounded startup witness for the already pinned SD8887 p189 donor.

Only public donor pages are mapped; stop on first attempted write or missing
instruction/data coverage. No register patching, extra hardware mapping, ROM
substitution, device interaction, or raw donor output.
"""
import json
from pathlib import Path
import struct
import sys
import bisect
from unicorn import (Uc,UcError,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN,
                     UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_READ_UNMAPPED,UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_FETCH_UNMAPPED)
from unicorn.arm_const import UC_ARM_REG_PC
from unicorn import __version__

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"cre_wrt_r11"/"sd8887"))
from segments import SOURCES,obtain,parse

OUT=Path("out-sd8887-startup")
OUT.mkdir(exist_ok=True)
PAGE=4096
report={"schema":"rdte.sd8887.read-only-startup-witness/1",
        "claim_ceiling":"BOUNDED_STARTUP_OBSERVATION_ONLY",
        "stock_linksys_identity_proven":False,"group_roles_proven":False,
        "firmware_boot_completed":False,"firmware_replaced":False,
        "physical_device_or_rf":False,"native_sdio_loader_executed":False,
        "cases":[],"verdict":"NOT_RUN"}

def intervals(records,normalize):
    rows=[]
    for addr,data in records:
        if not data:
            continue
        if normalize and addr>>28==0xa:
            if addr+len(data)>0xb0000000:
                raise ValueError("normalization boundary")
            addr &= 0x0fffffff
        if addr+len(data)>1<<32:
            raise ValueError("address wrap")
        rows.append((addr,data))
    merged=[]
    for addr,data in sorted(rows,key=lambda x:x[0]):
        end=addr+len(data)
        if merged and addr<merged[-1][1]:
            raise ValueError("overlap")
        if merged and addr==merged[-1][1]:
            merged[-1]=(merged[-1][0],end)
        else:
            merged.append((addr,end))
    return rows,merged

def trial(records,normalize,budget):
    mapped,ranges=intervals(records,normalize)
    starts=[a for a,_ in ranges]
    def covered(addr,n):
        i=bisect.bisect_right(starts,addr)-1
        return i>=0 and addr+n<=ranges[i][1]
    pages=set()
    for a,b in ranges:
        pages.update(range(a//PAGE,(b-1)//PAGE+1))
    if not pages or len(pages)>1024:
        raise ValueError("page budget")
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    for p in sorted(pages):
        u.mem_map(p*PAGE,PAGE)
    for a,data in mapped:
        u.mem_write(a,data)
    start,payload=records[0]
    if normalize:
        start &= 0x0fffffff
    if len(payload)<0x28 or struct.unpack_from("<I",payload)[0]!=0xe59ff01c:
        raise ValueError("vector contract mismatch")
    expected=struct.unpack_from("<I",payload,0x24)[0]
    before=list(u.mem_regions())
    fetched=[]
    boundary=[]
    def record(kind,address,width):
        if not boundary:
            boundary.append({"kind":kind,"address":hex(address),"width":width})
    def code(uc,address,size,_):
        if not covered(address,size):
            record("FETCH_OUTSIDE_PAYLOAD",address,size)
            uc.emu_stop()
            return
        fetched.append(address)
    def read(uc,access,address,size,value,_):
        if not covered(address,size):
            record("READ_OUTSIDE_PAYLOAD",address,size)
            uc.emu_stop()
    def write(uc,access,address,size,value,_):
        record("WRITE_ATTEMPT_STOP",address,size)
        uc.emu_stop()
    def unmapped(uc,access,address,size,value,_):
        record("UNMAPPED_ACCESS_"+str(access),address,size)
        return False
    u.hook_add(UC_HOOK_CODE,code)
    u.hook_add(UC_HOOK_MEM_READ,read)
    u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED,unmapped)
    err=None
    try:
        u.emu_start(start,0xf0000000,timeout=500000,count=budget)
    except UcError as ex:
        err=type(ex).__name__
    return {"instruction_fetch_count":len(fetched),
            "vector_and_successor_witness":len(fetched)>=2 and fetched[:2]==[start,expected],
            "first_boundary":boundary[0] if boundary else None,
            "error_class":err,"map_unchanged":before==list(u.mem_regions()),
            "budget":budget}

def main():
    if __version__!="2.1.4":
        raise ValueError("Unicorn version drift")
    label,commit,size,digest,nloads,nsplits=SOURCES[0]
    if label!="p189":
        raise ValueError("source selection drift")
    _,blob=obtain(commit,size,digest)
    groups,splits,counts=parse(blob)
    if len(groups)!=2 or len(splits)!=1 or counts[1]!=nloads or counts[6]!=nsplits:
        raise ValueError("framing drift")
    report.update({"source_commit":commit,"source_sha256":digest,"load_records":nloads})
    for i,records in enumerate(groups):
        normalized=i==0
        for budget in (2,64):
            a=trial(records,normalized,budget)
            b=trial(records,normalized,budget)
            if a!=b or not a["map_unchanged"]:
                raise AssertionError("nonrepeatable observation")
            if not a["vector_and_successor_witness"]:
                raise AssertionError("known two-fetch witness did not reproduce")
            report["cases"].append({"group":i,"normalized":normalized,"replicates":2,"observation":a})
        if normalized:
            a=trial(records,False,2)
            if a["vector_and_successor_witness"] or a["first_boundary"] is None or not a["map_unchanged"]:
                raise AssertionError("unnormalized negative did not stop")
            report["cases"].append({"group":i,"normalized":False,"negative":True,"replicates":1,"observation":a})
    report["verdict"]="PASS_BOUNDED_SD8887_STARTUP_WITNESS"

try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:200]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
