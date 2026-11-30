#!/usr/bin/env python3
"""R12 source-only Nano DRAM discrepancy leads from pinned GPL source donors.

No boot execution, physical memory measurement, firmware modification, keys,
closed vendor binary payloads or actual hardware qualification occurs here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PINS={
 "uboot":"5508406582f6f7120dce0c4b3059819a41788db2",
 "qemu":"1e835d58bbf9ad818047ceba2257f1dcbda3911b",
 "linux":"adc218676eef25575469234709c2d87185ca223a"
}
DT="arch/arm64/boot/dts/nvidia/tegra210-p3450-0000.dts"
SEARCH=re.compile(r"(?i)(?:dram_init|ram_size|sdram|dram_size|memory_region_init_ram|memory_region_add_subregion|ram_bank|dram_get|tegra_ram)")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def git(root):
    p=subprocess.run(["git","-C",str(root),"rev-parse","HEAD"],
        capture_output=True,text=True,timeout=20)
    if p.returncode:
        raise RuntimeError("Cannot read pinned GPL source revision "+p.stderr[-220:])
    return p.stdout.strip()

def check_revision(name,actual):
    if name not in PINS or actual!=PINS[name]:
        raise RuntimeError("Unapproved source revision: "+name)

def check_board_id(source):
    if "NVIDIA Jetson Nano Developer Kit" not in source or "nvidia,p3450-0000" not in source:
        raise RuntimeError("Wrong Nano board model/compatible")

def memory_node(root):
    path=root/DT
    blob=path.read_bytes()
    src=blob.decode("utf-8")
    check_board_id(src)
    region=re.search(r"memory@80000000\s*\{(.*?)\};",src,re.S)
    cells=re.search(r"reg\s*=\s*<([^>]+)>",region.group(1)) if region else None
    if cells is None:
        raise RuntimeError("Nano device-tree memory definition missing")
    words=[int(x,0) for x in cells.group(1).split()]
    if len(words)!=4 or words[:2]!=[0,0x80000000]:
        raise RuntimeError("Unexpected source memory reg format")
    size=(words[2]<<32)|words[3]
    if size!=0x100000000:
        raise RuntimeError("Nano DTS source size changed: requires review")
    return {"path":DT,"source_git_sha":PINS["linux"],
            "file_sha256":sha(blob),"device_tree_default_ram_bytes":size,
            "device_tree_default_ram_gib":4,
            "actual_qemu_or_physical_ram_capacity":"NOT_MEASURED"}

def scan_source(root,parts,name):
    found=[]
    for path in parts:
        if not (root/path).exists():
            raise RuntimeError("Missing pinned GPL source directory "+path)
        found+=list((root/path).rglob("*"))
    files=sorted(set(p for p in found if p.is_file() and p.suffix.lower() in
                     (".c",".h",".s",".cpp",".cc",".dts",".dtsi")))
    if len(files)>1500:
        raise RuntimeError("Exceeded bounded source candidate count")
    examples=[];affected=0;hits=0
    for path in files:
        blob=path.read_bytes()
        if len(blob)>2*1024*1024:
            continue
        matches=[(n,line.strip()[:190]) for n,line in enumerate(
                 blob.decode("utf-8","replace").splitlines(),1) if SEARCH.search(line)]
        if matches:
            affected+=1
            hits+=len(matches)
            for n,line in matches[:5]:
                if len(examples)<80:
                    examples.append({"path":path.relative_to(root).as_posix(),
                                    "line":n,"text":line,
                                    "sha256":sha(blob)})
    if hits<1:
        raise RuntimeError("No source DRAM candidates for "+name)
    return {"name":name,"git_revision":PINS[name],
            "source_files_screened":len(files),
            "source_files_matching":affected,"source_line_matches":hits,
            "source_examples":examples,
            "diagnostic_fidelity":"F0_CANDIDATE_SOURCE_ONLY"}

def refuses(fn):
    try:
        fn()
    except (ValueError,RuntimeError):
        return True
    return False

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("uboot","qemu","linux","out"):
        parser.add_argument("--"+arg,required=True,type=Path)
    a=parser.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    result={"schema":"cre.jfl.nano-dram-open-source-candidates/1",
            "pass":False,"fidelity":"F0_PINNED_SOURCE_NOT_RUNTIME",
            "physical_jetson_measured":False,"qemu_executed_in_this_run":False,
            "vendor_firmware_bytes_acquired":False,
            "proprietary_source_identity_recovered":False,
            "source_code_modified":False}
    try:
        for k in PINS:
            check_revision(k,git(getattr(a,k)))
        dts=memory_node(a.linux)
        ub=scan_source(a.uboot,["arch/arm/mach-tegra","board/nvidia/p3450-0000"],"uboot")
        qm=scan_source(a.qemu,["hw/arm/tegra2"],"qemu")
        result.update({"pass":True,"linux_nano_source_dts":dts,
          "open_uboot":ub,"open_qemu":qm,
          "historical_R11_native_observation":{
             "source_run":46349541678,
             "source_rerun_here":False,
             "qmp_requested_mib":[512,1024],
             "u_boot_reported_gib":8,
             "no_prompt_through_host_seconds":6},
          "negative_controls":{
             "pin_mismatch_refusal":refuses(lambda:check_revision("linux","0"*40)),
             "wrong_board_refusal":refuses(lambda:check_board_id("NVIDIA AGX Xavier Developer Kit nvidia,tegra194")),
             "no_physical_parity_inferred":result["physical_jetson_measured"] is False},
          "next_native_gate":"Instrument source-local U-Boot DRAM initialization and emulated Tegra memory-controller readbacks with independent positive/negative real QTest witnesses"})
        lines=["# Source-only Nano DRAM discrepancy investigation (F0)","",
          "Pinned GPL Nano Linux v6.12 DTS default memory = 4GiB from 0x80000000.",
          "This is a board-tree source default, not physical or current QEMU-mapped RAM.",
          "Native R11 QMP reported 512/1024MiB while U-Boot printed 8GiB; not re-executed here.",""]
        for group in (ub,qm):
            lines.extend(["## "+group["name"],"",
              "Source files matching DRAM terms: "+str(group["source_files_matching"]),""])
            for x in group["source_examples"][:20]:
                lines.append("- {}:{}: {}".format(x["path"],x["line"],x["text"]))
            lines.append("")
        lines.append("Exact virtual-memory-controller cause remains UNKNOWN until independent native observations.")
        (a.out/"dram-source.md").write_text("\n".join(lines)+"\n")
    except Exception as e:
        result["error"]=str(e)
    (a.out/"dram-source.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result.get(k) for k in ("pass","linux_nano_source_dts","error")},indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
