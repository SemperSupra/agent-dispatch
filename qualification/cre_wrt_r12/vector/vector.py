#!/usr/bin/env python3
"""Execute first actual ARM exception-vector instruction of pinned SD8887 groups.

Strictly one actual firmware instruction per group; no host-command, Wi-Fi, BT
driver, physical radio, full firmware boot or executable entry-point promotion.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_FETCH_UNMAPPED,UC_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC

SOURCE_PATH=Path(__file__).resolve().parents[2]/"cre_wrt_r11"/"sd8887"
sys.path.insert(0,str(SOURCE_PATH))
from segments import SOURCES, obtain, parse  # pinned exact-source R11 corpus

ROOT=Path(os.getenv("CRE_8887_VECTOR_EVIDENCE","/tmp/cre-wrt-r12-vector"))
ROOT.mkdir(parents=True,exist_ok=True)
REPORT={
    "schema":"cre-wrt-sd8887-real-arm-vector-r12-v1",
    "claim_ceiling":"ONE_ACTUAL_FIRMWARE_ARM_INSTRUCTION_PER_PINNED_GROUP_ONLY",
    "source":"same exact NXP public revisions already qualified by R11",
    "arm_exception_vector_word":"0xe59ff01c",
    "firmware_isa_exhaustively_classified":False,
    "group_wlan_bluetooth_identity": "UNKNOWN",
    "stock_linksys_sd8887_blob_identified":False,
    "native_cre_runtime_connected":False,
    "physical_rf_access":False,
    "group_execution_receipts":[],
    "verdict":"NOT_RUN"
}
PAGE=4096
SENTINEL=0xF0000000
INVALID_TARGET=0xEF000000

def align_down(x):
    return x & ~(PAGE-1)
def align_up(x):
    return (x+PAGE-1)&~(PAGE-1)

def first_region(records):
    ordered=sorted(records,key=lambda x:x[0])
    begin=ordered[0][0]
    end=begin
    relevant=[]
    for address,data in ordered:
        if address>end:break
        end=max(end,address+len(data))
        relevant.append((address,data))
    if end-begin<40 or end-begin>1_048_576:
        raise RuntimeError("first instruction region out of scope")
    return begin,end,relevant

def new_cpu(records):
    # Only pages containing actual downloader payload are admitted. The
    # first vector may transfer to a discontiguous region in its own image.
    emulator=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    pages=set()
    for addr,blob in records:
        if not blob: continue
        pages.update(range(align_down(addr),align_up(addr+len(blob)),PAGE))
    if not pages or len(pages)>500:
        raise RuntimeError("invalid group page budget")
    for page in sorted(pages):
        emulator.mem_map(page,PAGE)
    for addr,blob in records:
        if blob:emulator.mem_write(addr,blob)
    return emulator

def execute(actual_version,group_no,records):
    begin,end,relevant=first_region(records)
    if begin%4!=0:
        raise RuntimeError("unaligned first vector address")
    first=int.from_bytes(relevant[0][1][:4],"little")
    if first!=0xE59FF01C:
        raise RuntimeError(f"first vector word not expected 0xE59FF01C at {hex(begin)}")
    vector_load=begin+8+0x1c
    if not begin<=vector_load<=end-4:
        raise RuntimeError("ARM vector literal is outside first contiguous region")
    expected=int.from_bytes(next(
        blob[vector_load-addr:vector_load-addr+4]
        for addr,blob in relevant if addr<=vector_load and vector_load+4<=addr+len(blob)
    ),"little")
    u=new_cpu(records)
    observed=[];executed=[];positive_fetch_unmapped=[]
    def memory(uc,kind,address,size,value,_):
        if kind==UC_MEM_READ:
            observed.append({"kind":"read","physical_address":hex(address),"size":size})
    def instruction(uc,address,size,_):
        if len(executed)<5:executed.append(hex(address))
    def missing_positive(uc,access,address,size,value,_):
        positive_fetch_unmapped.append({"address":hex(address),"size":size,"access":access})
        return False
    u.hook_add(UC_HOOK_MEM_READ,memory)
    u.hook_add(UC_HOOK_CODE,instruction)
    u.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED,missing_positive)
    positive_error=None
    try:
        u.emu_start(begin,SENTINEL,timeout=600_000,count=1)
    except Exception as exc:
        positive_error={"type":type(exc).__name__,"detail":str(exc)[:180]}
    actual=u.reg_read(UC_ARM_REG_PC)
    first_instruction_witness=bool(
        executed and executed[0]==hex(begin) and
        actual==expected and
        any(x["physical_address"]==hex(vector_load) and x["size"]==4 for x in observed))
    # A vector whose next target is not in this exact payload image can still
    # establish one executed ARM LDR-PC. It cannot qualify any further code.
    fetch_boundary_ok=(positive_error is None or
        ("UC_ERR_FETCH_UNMAPPED" in positive_error["detail"] and
         positive_fetch_unmapped and positive_fetch_unmapped[0]["address"]==hex(expected)))
    if actual%4!=0:
        raise RuntimeError("actual vector target not ARM word-aligned")
    # One-instruction negative test: corrupt only ephemeral memory literal to an
    # unmapped destination, then require the next fetch to fail instead of
    # silently extending the model to invented hardware.
    neg=new_cpu(records)
    neg.mem_write(vector_load,INVALID_TARGET.to_bytes(4,"little"))
    invalid=[]
    def missing(uc,access,address,size,value,_):
        invalid.append({"address":hex(address),"size":size,"access":access})
        return False
    neg.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED,missing)
    err=None
    try:
        neg.emu_start(begin,SENTINEL,timeout=800_000,count=2)
    except Exception as exc:
        err={"type":type(exc).__name__,"detail":str(exc)[:180]}
    if not err or not invalid or invalid[0]["address"]!=hex(INVALID_TARGET):
        raise RuntimeError("fabricated unmapped branch-target negative control did not fail")
    return {
        "version":actual_version,"group_index":group_no,
        "group_identity":"UNKNOWN",
        "first_contiguous_address":hex(begin),
        "first_contiguous_end_exclusive":hex(end),
        "mapped_payload_pages":len(set(p for a,b in records for p in range(align_down(a),align_up(a+len(b)),PAGE))),
        "first_opcode":hex(first),
        "literal_address":hex(vector_load),
        "encoded_branch_target":hex(expected),
        "actual_next_pc":hex(actual),
        "actual_instruction_count_witness":len(executed),
        "first_instruction_witness":first_instruction_witness,
        "positive_error":positive_error,
        "positive_fetch_unmapped":positive_fetch_unmapped[:3],
        "fetch_boundary_consistent":bool(fetch_boundary_ok),
        "memory_read_witnesses":observed[:12],
        "negative_branch_target":hex(INVALID_TARGET),
        "negative_fetch_unmapped_witness":invalid[:3],
        "negative_error":err,
        "claim":"Actual pinned ARM vector LDR PC instruction only if first_instruction_witness and fetch_boundary_consistent are true; next target may be unmodeled."
    }

try:
    from unicorn import __version__ as unicorn_version
    REPORT["unicorn_version"]=unicorn_version
    if unicorn_version!="2.1.4":
        raise RuntimeError("Unicorn version not admitted")
    for label,commit,length,digest,nloads,nsplits in SOURCES:
        url,payload=obtain(commit,length,digest)
        groups,splits,counts=parse(payload)
        if counts[1]!=nloads or counts[6]!=nsplits:
            raise RuntimeError("source format changed since R11")
        for idx,group in enumerate(groups):
            REPORT["group_execution_receipts"].append(execute(label,idx,group))
    if len(REPORT["group_execution_receipts"])!=5:
        raise RuntimeError("expected five group vectors across three pinned revisions")
    if not all(r["first_instruction_witness"] and r["fetch_boundary_consistent"]
               and r["negative_error"] and r["negative_fetch_unmapped_witness"]
               for r in REPORT["group_execution_receipts"]):
        raise RuntimeError("one or more real instruction/boundary witnesses failed")
    REPORT["verdict"]="PASS_BOUNDED_ACTUAL_SD8887_VECTOR_ONLY"
except Exception as exc:
    REPORT["verdict"]="BLOCKED_OR_FALSIFIED"
    REPORT["error"]={"type":type(exc).__name__,"detail":str(exc)[:550]}
(ROOT/"sd8887-arm-vector-evidence.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],"groups":[{
    "version":r["version"],"group":r["group_index"],"vector":r["first_opcode"],
    "target":r["actual_next_pc"],"deny":bool(r["negative_error"]),
    "executed":r["first_instruction_witness"],"next_fetch_unmapped":r["positive_fetch_unmapped"]
    } for r in REPORT["group_execution_receipts"]],
    "error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_BOUNDED_ACTUAL_SD8887_VECTOR_ONLY" else 1)
