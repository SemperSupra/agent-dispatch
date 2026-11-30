#!/usr/bin/env python3
"""Execute bounded actual SD8887 reset-vector successor with explicit loader rebase.

Hypothesis: historical Marvell type-6 pre-split A-nibble downloader addresses
are host-side tags that map to CPU addresses with the top nibble removed.
Only actual downloader payload pages are mapped. No target peripheral models.
"""
import json
import os
from pathlib import Path
import struct
import sys

from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_FETCH_UNMAPPED
from unicorn.arm_const import UC_ARM_REG_PC

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"cre_wrt_r11"/"sd8887"))
from segments import SOURCES,obtain,parse

OUT=Path(os.getenv("CRE_8887_REBASE_EVIDENCE","/tmp/cre-wrt-r13-rebase"))
OUT.mkdir(parents=True,exist_ok=True)
PAGE=4096
STOP=0xf0000000
REPORT={"schema":"cre-wrt-sd8887-loader-normalization-r13-v1",
        "source_prior_art":"x0rloser/ps4_wifi_bt fw_to_elf.py: A-high-nibble downloader address normalization",
        "claim_ceiling":"ACTUAL_SD8887_VECTOR_TO_NEXT_CODE_FETCH_ONLY",
        "cpu_isa_completeness":False,
        "wlan_bluetooth_group_identity":"UNKNOWN",
        "stock_linksys_firmware_identity":False,
        "native_cre_runtime_connected":False,
        "physical_device_or_rf":False,
        "experiments":[],"verdict":"NOT_RUN"}

def normalized(addr,enabled):
    return addr&0x0fffffff if enabled and (addr&0xf0000000)==0xa0000000 else addr

def cpu(records,rebase):
    uc=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    pages=set()
    mapped=[]
    for address,payload in records:
        start=normalized(address,rebase)
        if start+len(payload)>0x100000000:
            raise RuntimeError("address wrap")
        mapped.append((start,payload))
        if payload:
            pages.update(range(start&~(PAGE-1),(start+len(payload)+PAGE-1)&~(PAGE-1),PAGE))
    if not pages or len(pages)>1024:
        raise RuntimeError("payload page budget exceeded")
    for p in sorted(pages): uc.mem_map(p,PAGE)
    for addr,payload in mapped:
        if payload:uc.mem_write(addr,payload)
    return uc

def run_one(label,group_num,records,force_rebase):
    start_address,payload=records[0]
    if len(payload)<0x28 or struct.unpack_from("<I",payload)[0]!=0xe59ff01c:
        raise RuntimeError("input vector opcode and literal not independently verified")
    target=struct.unpack_from("<I",payload,0x24)[0]
    start=normalized(start_address,force_rebase)
    uc=cpu(records,force_rebase)
    fetched=[];unmapped=[]
    def code(uc,address,size,_):
        if len(fetched)<5:fetched.append(hex(address))
    def invalid(uc,access,address,size,value,_):
        unmapped.append({"address":hex(address),"size":size,"access":access})
        return False
    uc.hook_add(UC_HOOK_CODE,code)
    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED,invalid)
    err=None
    try: uc.emu_start(start,STOP,timeout=700_000,count=2)
    except Exception as ex:err={"type":type(ex).__name__,"detail":str(ex)[:180]}
    return {
        "version":label,"group_index":group_num,
        "downloader_base":hex(start_address),
        "rebase_a_nibble":force_rebase,"cpu_start":hex(start),
        "encoded_reset_target":hex(target),
        "instruction_fetch_addresses":fetched,
        "final_pc":hex(uc.reg_read(UC_ARM_REG_PC)),
        "unmapped_fetches":unmapped[:4],
        "error":err,
        "target_instruction_fetched":len(fetched)>=2 and fetched[0]==hex(start) and fetched[1]==hex(target),
        "claim":"Code was fetched at encoded reset target only if target_instruction_fetched=true; does not imply successful RTOS boot."
    }

try:
    from unicorn import __version__ as uv
    REPORT["unicorn_version"]=uv
    if uv!="2.1.4":raise RuntimeError("unapproved emulator version")
    for label,commit,size,dig,nloads,nsplits in SOURCES:
        url,blob=obtain(commit,size,dig)
        groups,splits,counts=parse(blob)
        if counts[1]!=nloads or counts[6]!=nsplits:
            raise RuntimeError("source corpus drift")
        for index,records in enumerate(groups):
            needs_rebase=bool(index==0 and nsplits)
            if needs_rebase:
                baseline=run_one(label,index,records,False)
                baseline["role"]="negative_unnormalized"
                REPORT["experiments"].append(baseline)
                if baseline["target_instruction_fetched"] or not baseline["unmapped_fetches"]:
                    raise AssertionError("unnormalized control unexpectedly reached reset target")
            actual=run_one(label,index,records,needs_rebase)
            actual["role"]="candidate_normalized" if needs_rebase else "native_downloader_address"
            REPORT["experiments"].append(actual)
    candidates=[x for x in REPORT["experiments"] if x["role"]!="negative_unnormalized"]
    controls=[x for x in REPORT["experiments"] if x["role"]=="negative_unnormalized"]
    if len(candidates)!=5 or len(controls)!=2:
        raise RuntimeError("expected five actual image entries and two negatives")
    if not all(x["target_instruction_fetched"] for x in candidates):
        REPORT["verdict"]="FAIL_TARGET_NEXT_CODE_FETCH"
    else:
        REPORT["verdict"]="PASS_REAL_SD8887_VECTOR_REBASE_TARGET_FETCH_ONLY"
except Exception as ex:
    REPORT["verdict"]="BLOCKED_OR_FALSIFIED"
    REPORT["error"]={"type":type(ex).__name__,"detail":str(ex)[:450]}
(OUT/"8887-rebase.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],"results":[{
    "v":x["version"],"g":x["group_index"],"role":x["role"],
    "fetched":x["instruction_fetch_addresses"],"unmapped":x["unmapped_fetches"][:1],
    "error":x["error"]
    } for x in REPORT["experiments"]],"error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_REAL_SD8887_VECTOR_REBASE_TARGET_FETCH_ONLY" else 1)
