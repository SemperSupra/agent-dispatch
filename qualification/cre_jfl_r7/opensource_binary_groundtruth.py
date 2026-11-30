#!/usr/bin/env python3
"""Ground-truth reverse-engineering benchmark on *source-built GPL* Jetson U-Boot.

Load the previously accepted U-Boot ELF (with symbols) and raw BIN (without
them). Run AArch64 disassembly, measure function ground truth, provide a
deterministic baseline for CRE recovery tools; no proprietary NVIDIA bits.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import re
import subprocess
import sys

SOURCE="5508406582f6f7120dce0c4b3059819a41788db2"
EXPECTED={
 "tx1":"tegra210-p2371-2180",
 "nano":"tegra210-p3450-0000",
 "tx2":"tegra186-p2771-0000-500"
}
def check(args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=90)
    if p.returncode:
        raise RuntimeError(f"command {args} exit={p.returncode} stderr={p.stderr[-1000:]}")
    return p.stdout
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--board",required=True,choices=EXPECTED)
    p.add_argument("--input",required=True)
    p.add_argument("--output",required=True)
    a=p.parse_args()
    d=pathlib.Path(a.input)
    out=pathlib.Path(a.output)
    out.mkdir(parents=True,exist_ok=True)
    folders=[x.parent for x in d.rglob("u-boot.elf") if (x.parent/"u-boot.bin").is_file()]
    if len(folders)!=1:raise RuntimeError("Expected exactly one ELF/raw pair, found "+str(len(folders)))
    root=folders[0]
    prior=json.loads((root/"verdict.json").read_text())
    if prior["board_family"]!=a.board or prior["source_commit"]!=SOURCE or prior["target_device_tree"]!=EXPECTED[a.board] or not prior["pass"]:
        raise RuntimeError("Cannot reuse unqualified or wrong-board firmware donor")
    elf,raw=root/"u-boot.elf",root/"u-boot.bin"
    if prior["files"]["u-boot.elf"]["sha256"]!=sha(elf) or prior["files"]["u-boot.bin"]["sha256"]!=sha(raw):
        raise RuntimeError("Firmware binary custody violated")
    if not elf.read_bytes().startswith(b"\x7fELF") or raw.read_bytes().startswith(b"\x7fELF"):
        raise RuntimeError("ELF/raw negative control failed")
    header=check(["aarch64-linux-gnu-readelf","-h",str(elf)])
    if "Machine:                           AArch64" not in header:
        raise RuntimeError("ELF architecture mismatch")
    symtxt=check(["aarch64-linux-gnu-readelf","-sW",str(elf)])
    funcs=[]
    for line in symtxt.splitlines():
        match=re.match(r"\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+FUNC\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$",line)
        if not match:continue
        addr,size,bind,visibility,ndx,name=match.groups()
        if ndx=="UND" or not name.strip():continue
        funcs.append({
            "addr":"0x"+addr.lower(),"size":int(size),
            "binding":bind,"name":name.strip(),
            "section":ndx
        })
    if len(funcs)<60:
        raise RuntimeError("Insufficient source-labeled functions in U-Boot ELF "+str(len(funcs)))
    funcs.sort(key=lambda x:(int(x["addr"],16),x["name"]))
    # Select only a bounded disassembly window at actual platform text address.
    start=0x80080000
    sample=check(["aarch64-linux-gnu-objdump","-D","-b","binary","-m","aarch64",
                  "--adjust-vma=0x80080000",
                  "--start-address=0x80080000",
                  "--stop-address=0x80080400",
                  str(raw)])
    instructions=[line for line in sample.splitlines()
                  if re.match(r"\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]{8}\s+",line)]
    if len(instructions)<10:
        raise RuntimeError("Blind binary disassembler did not decode ARM64 instructions")
    (out/"blind-raw-binary-objdump.txt").write_text(sample)
    with (out/"open-elf-function-groundtruth.csv").open("w",newline="") as fp:
        w=csv.DictWriter(fp,fieldnames=("addr","size","binding","name","section"))
        w.writeheader()
        w.writerows(funcs)
    target_names=[x for x in funcs if re.search(r"(?:uart|tegra|i2c|usb|boot|mmc|fdt)",x["name"],re.I)]
    verdict={
        "schema":"cre.jfl.source-built-firmware-groundtruth/1",
        "board":a.board,"source_repository":"u-boot/u-boot","source_revision":SOURCE,
        "bootloader":"U-Boot v2026.10","source_available_under_gpl":True,
        "raw_bin_sha256":sha(raw),"source_labeled_elf_sha256":sha(elf),
        "source_binary_accepted_receipt":True,
        "open_elf_function_count":len(funcs),
        "source_labeled_functions_named_like_hardware":len(target_names),
        "example_function_names":[x["name"] for x in target_names[:25]],
        "raw_disassembled_window":{"base":"0x80080000","bytes":1024,"recognized_arm64_lines":len(instructions)},
        "negative_raw_is_not_elf":True,"negative_wrong_board_rejected_by_manifest":True,
        "firmware_executed":False,"physical_jetson_boot_qualified":False,
        "proprietary_vendor_binary_analyzed":False,
        "fidelity":"F0_GPL_BINARY_DISASSEMBLY_WITH_SYMBOL_GROUND_TRUTH",
        "pass":True,
        "next":"Blind function-boundary recovery via Ghidra/Rizin against the stripped raw BIN, comparing exact function addresses to this GNU GPL ELF. Do not infer original NVIDIA firmware source."
    }
    (out/"verdict.json").write_text(json.dumps(verdict,indent=2)+"\n")
    print(json.dumps({"board":a.board,"functions":len(funcs),"hardware_named":len(target_names),
                      "raw_disasm_lines":len(instructions),"pass":True,
                      "fidelity":verdict["fidelity"]},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("GPL_FIRMWARE_GROUNDTRUTH_FAIL: "+str(e),file=sys.stderr)
        raise
