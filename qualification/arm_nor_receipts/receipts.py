#!/usr/bin/env python3
"""Generic read-only reference, two-mode receipt qualification, NOT a DOE."""
import hashlib
import importlib.util
import json
from pathlib import Path
import math
import subprocess
import sys
import time

def module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result

BASE=Path(__file__).resolve().parents[1]
doe=module("reference_doe",BASE/"arm_nor_doe/doe.py")
checker=module("reference_checker",BASE/"arm_nor_reference/check.py")

def need(ok,why):
    if not ok:
        raise ValueError(why)
def hashes(root):
    return {c:doe.sha(root/(c+".raw")) for c in doe.CASES}
def validate(row,expected):
    need(row["mode"] in doe.MODES and row["before"]==row["after"]==expected,"backing receipt")
    need(set(row["children"])==set(doe.CASES),"two child receipts")
    for child in row["children"].values():
        need(child["exit_code"]==0,"child exit code")
        need(0<=child["launch_ns"]<=child["spawn_return_ns"]<=child["wait_return_ns"],"observation chronology")
        need(len(child["serial_sha256"])==64,"serial digest")
    if row["mode"]=="serial":
        need(row["children"]["positive"]["wait_return_ns"]<=row["children"]["negative"]["launch_ns"],"serial ordering")
        need(row["parallel_poll"] is None,"serial poll")
    else:
        pos,neg=(row["children"][c] for c in doe.CASES)
        need(max(pos["spawn_return_ns"],neg["spawn_return_ns"])<=min(pos["wait_return_ns"],neg["wait_return_ns"]),"parallel launch ordering")
        poll=row["parallel_poll"]
        need(set(poll)==set(doe.CASES),"parent poll samples")
        for c in doe.CASES:
            need(poll[c]["sample_start_ns"]<=poll[c]["sample_end_ns"]<=row["children"][c]["wait_return_ns"],"poll chronology")
            need(poll[c]["return_code"] is None or poll[c]["return_code"]==0,"poll exit")
    return True

def run(root,out,mode,expected):
    result={"mode":mode,"before":hashes(root),"children":{},"parallel_poll":None}
    need(result["before"]==expected,"before backing")
    procs={};files={};paths={}
    try:
        for c in doe.CASES:
            path=out/f"{mode}-{c}.log";paths[c]=path
            files[c]=path.open("wb")
            launch=time.monotonic_ns()
            procs[c]=subprocess.Popen(doe.command(root,c),stdout=files[c],stderr=subprocess.STDOUT)
            result["children"][c]={"launch_ns":launch,"spawn_return_ns":time.monotonic_ns()}
            if mode=="serial":
                rc=procs[c].wait(timeout=120)
                result["children"][c].update(exit_code=rc,wait_return_ns=time.monotonic_ns())
        if mode=="parallel":
            result["parallel_poll"]={}
            for c in doe.CASES:
                start=time.monotonic_ns();rc=procs[c].poll();end=time.monotonic_ns()
                result["parallel_poll"][c]={"sample_start_ns":start,"sample_end_ns":end,"return_code":rc}
            deadline=time.monotonic()+120
            for c in doe.CASES:
                rc=procs[c].wait(timeout=max(0.1,deadline-time.monotonic()))
                result["children"][c].update(exit_code=rc,wait_return_ns=time.monotonic_ns())
    finally:
        for p in procs.values():
            if p.poll() is None:p.kill();p.wait()
        for f in files.values():f.close()
        result["after"]=hashes(root)
        for c in paths:
            result["children"].setdefault(c,{})["serial_sha256"]=doe.sha(paths[c])
        (out/f"{mode}-receipt.json").write_text(json.dumps(result,indent=2)+"\n")
    validate(result,expected)
    for c in doe.CASES:
        serial=paths[c].read_text(errors="replace")
        need("Concatenating MTD devices:" in serial,"geometry")
        checker.validate(serial.splitlines(),c=="positive")
    print("RECEIPT_MODE_PASS",mode,flush=True)

def main():
    root=Path(sys.argv[1]).resolve();out=root/"receipts";out.mkdir()
    expected={c:checker.expected_hash(m) for c,m,_ in checker.CASES}
    meta={"schema":"generic-nor-receipts/v1","slot":int(sys.argv[2]),"census":doe.census(),"kernel_source":(root/"kernel-ref.log").read_text().strip(),"image_sha256":{p:doe.sha(root/p) for p in ("linux/arch/arm/boot/zImage","linux/.config","initramfs.cpio.gz")}}
    (out/"provenance.json").write_text(json.dumps(meta,indent=2)+"\n")
    for m in doe.MODES:run(root,out,m,expected)
if __name__=="__main__":
    main()

