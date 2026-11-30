#!/usr/bin/env python3
"""Independent exact-source comparator over two real R11 public QEMU receipts."""
import argparse
import copy
import json
from pathlib import Path
import sys

INPUT_COMMITS={"uboot":"5508406582f6f7120dce0c4b3059819a41788db2",
               "qemu":"1e835d58bbf9ad818047ceba2257f1dcbda3911b"}
SIZES=(1024,2048)

def validate(v,size):
    if v.get("schema")!="cre.jfl.post-banner-memory-census/1":
        raise ValueError("Wrong R11 schema")
    if not v.get("pass") or v.get("configured_memory_mib")!=size:
        raise ValueError("Missing native PASS/expected RAM arm")
    if v.get("source_uboot_commit")!=INPUT_COMMITS["uboot"] or v.get("source_qemu_commit")!=INPUT_COMMITS["qemu"]:
        raise ValueError("Source digest/revision mismatch")
    if v.get("physical_nvidia_jetson") is not False or v.get("full_boot_or_interactive_prompt_proven") is not False:
        raise ValueError("False fidelity or full-boot claim")
    if v.get("observed_uboot_banner") is not True:
        raise ValueError("No source-built GNU GPL U-Boot banner")
    mem=v.get("qmp_memory_size_summary")
    if not isinstance(mem,dict) or not isinstance(mem.get("base-memory"),int):
        raise ValueError("Missing actual QMP base-memory observation")
    if len(v.get("host_time_samples",[]))!=4:
        raise ValueError("Missing bounded native time samples")
    return {"configured_memory_mib":size,
            "qmp_base_memory_bytes":mem["base-memory"],
            "uboot_reported_dram":v.get("uboot_reported_dram"),
            "uart_bytes":v.get("uart_console_bytes"),
            "interactive_prompt_observed":v.get("observed_interactive_prompt")}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True)
    args=ap.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    report={"schema":"cre.jfl.post-banner-two-memory-critic/1",
            "pass":False,"fidelity":"F2_TWO_INDEPENDENT_NATIVE_QEMU_MODEL_CONFIGS",
            "actual_physical_memory_measured":False,"full_boot_proven":False}
    try:
        src={}
        observations={}
        for size in SIZES:
            target=args.root/str(size)/"verdict.json"
            if not target.is_file():
                raise ValueError("Missing required public-native arm "+str(size))
            v=json.loads(target.read_text())
            observations[str(size)]=validate(v,size)
            src[size]=v
        tamper=copy.deepcopy(src[1024])
        tamper["source_qemu_commit"]="0"*40
        negative_source=False
        try:
            validate(tamper,1024)
        except ValueError:
            negative_source=True
        tamper=copy.deepcopy(src[2048])
        tamper["qmp_memory_size_summary"]={}
        negative_missing=False
        try:
            validate(tamper,2048)
        except ValueError:
            negative_missing=True
        if not (negative_source and negative_missing):
            raise ValueError("Negative source/QMP mutation not refused")
        m1=observations["1024"];m2=observations["2048"]
        report["observed"]=observations
        report["negative_source_substitution_refused"]=True
        report["negative_absent_qmp_memory_refused"]=True
        report["qmp_base_memory_differs"]=m1["qmp_base_memory_bytes"]!=m2["qmp_base_memory_bytes"]
        report["uboot_reported_dram_same"]=m1["uboot_reported_dram"]==m2["uboot_reported_dram"]
        report["pass"]=True
        report["verdict"]="INDEPENDENT_TWO_CONFIG_RECEIPTS_ACCEPTED"
    except Exception as exc:
        report["error"]=str(exc)
        report["verdict"]="RECEIPTS_FAILED_OR_MISSING"
    (args.out/"comparison.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,indent=2))
    return 0 if report["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
