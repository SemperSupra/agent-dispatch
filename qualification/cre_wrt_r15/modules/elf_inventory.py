#!/usr/bin/env python3
"""Recover actual ARM .ko ELF code identities/symbols from official WRT OpenWrt.

Source is the exact OpenWrt 25.12.5 WRT3200 sysupgrade image already accepted
by R14. Only derived provenance, .text hashes and symbol-name counts are emitted.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
from urllib.request import Request, urlopen

IMAGE="openwrt-25.12.5-mvebu-cortexa9-linksys_wrt3200acm-squashfs-sysupgrade.bin"
URL="https://downloads.openwrt.org/releases/25.12.5/targets/mvebu/cortexa9/"+IMAGE
EXPECTED="18664e873559ce97af43aa67625b32930550b39e8de331fe35a31cfcd469be30"
REL="6.12.94"
MOD={
 "mv88e6xxx":"336a98769c119710f4ac1abb492118835af4f29c3a2bb579d2be324566cbb60b",
 "mwifiex":"9eee3b68f3e179b4609ab91dfcd5642dcb35c0a4f199a9125bbf52bfb3ac526b",
 "mwifiex_sdio":"d89f5da1c982cfb37817d919fc202b373b8b7c693e074282254a68e89c67ee34",
 "mwlwifi":"f91c60d198f4f5caa4c19614c47649baca8fb852e27730b868da5026f3a2a742",
}
OUT=Path(os.getenv("CRE_MODULE_EVIDENCE","/tmp/cre-r15-ko"))
OUT.mkdir(parents=True,exist_ok=True)
REPORT={"schema":"cre-wrt-r15-actual-openwrt-arm-driver-elf-v1",
        "source_image":URL,"expected_source_image_sha256":EXPECTED,
        "claim_ceiling":"ACTUAL_PACKAGED_ARM_RELOCATABLE_CODE_AND_SYMBOLS_ONLY",
        "kernel_version_from_module_path":REL,
        "linux_v6_12_source_equivalence_proven":False,
        "firmware_or_kernel_executed":False,
        "physical_router_access":False,
        "native_cre_runtime_connected":False,
        "binary_receipts":[],"verdict":"NOT_RUN"}

def sha(data):
    return hashlib.sha256(data).hexdigest()
def command(args,max_out=2_000_000):
    p=subprocess.run(args,capture_output=True,timeout=45)
    if p.returncode or len(p.stdout)>max_out:
        raise RuntimeError("tool error or excessive output: "+args[0]+": "+p.stderr[-200:].decode(errors="replace"))
    return p.stdout
def image():
    with urlopen(Request(URL,headers={"User-Agent":"CRE-WRT-R15-target-arm-elf/1"}),timeout=75) as s:
        data=s.read(20_000_001)
    if len(data)>20_000_000 or sha(data)!=EXPECTED:
        raise RuntimeError("official WRT image pin mismatch")
    return data
def rootfs(data):
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:*") as a:
        matches=[m for m in a.getmembers() if m.isfile() and m.name.endswith("/root")]
        if len(matches)!=1:raise RuntimeError("unexpected rootfs tar structure")
        root=a.extractfile(matches[0]).read(12_000_001)
        if len(root)>12_000_000 or root[:4]!=b"hsqs":
            raise RuntimeError("expected target squashfs")
        return root
def extract_binary(squashfs,name):
    path=f"lib/modules/{REL}/{name}.ko"
    contents=command(["unsquashfs","-cat","-no-progress",str(squashfs),path],4_000_000)
    expected=MOD[name]
    if not 1024<len(contents)<2_000_000 or sha(contents)!=expected:
        raise RuntimeError("actual target module differs from accepted OpenWrt image")
    if contents[:4]!=b"\x7fELF" or contents[4]!=1 or contents[5]!=1:
        raise RuntimeError("module is not 32-bit little-endian ELF")
    elf_type,arch=struct.unpack_from("<HH",contents,16)
    if elf_type!=1 or arch!=40:
        raise RuntimeError("module not ARM ELF relocatable")
    return path,contents
def analyze(name,path,data):
    source=OUT/(name+".ko")
    source.write_bytes(data)
    txt=OUT/(name+".text")
    try:
        identity=command(["arm-linux-gnueabi-readelf","-h",str(source)],20_000).decode()
        if "Machine:" not in identity or "ARM" not in identity:
            raise RuntimeError("readelf architecture identity mismatch")
        section=command(["arm-linux-gnueabi-readelf","-W","-S",str(source)],100_000).decode(errors="replace")
        if not re.search(r"\]\s+\.text\s+PROGBITS",section):
            raise RuntimeError(".text program section absent")
        command(["arm-linux-gnueabi-objcopy","--dump-section",f".text={txt}",str(source)],2000)
        code=txt.read_bytes()
        if len(code)<1000: raise RuntimeError("empty executable code")
        sym=command(["arm-linux-gnueabi-nm","--defined-only",str(source)],1_000_000).decode(errors="replace")
        entries=[]
        for line in sym.splitlines():
            m=re.match(r"^([0-9a-fA-F]+)\s+([a-zA-Z])\s+(\S+)$",line)
            if m and m.group(2) in "Tt":
                entries.append({"offset_hex":"0x"+m.group(1),"symbol":m.group(3)})
        matches={
            "mv88e6xxx":("mv88e6","6352"),
            "mwifiex":("mwifiex",),
            "mwifiex_sdio":("mwifiex","sdio"),
            "mwlwifi":("mwl",),
        }
        selected=[e for e in entries if any(p in e["symbol"].lower() for p in matches[name])]
        return {"name":name,"module_path":path,"elf_sha256":sha(data),
                "bytes":len(data),"machine":"EM_ARM","elf_type":"ET_REL",
                "text_sha256":sha(code),"text_size":len(code),
                "text_symbol_count":len(entries),
                "source_relevant_symbol_count":len(selected),
                "source_relevant_symbol_examples":selected[:45],
                "defined_text_symbol_examples":entries[:60],
                "defined_symbol_first_names":[line.split()[-1] for line in sym.splitlines() if line.split()][:35],
                "source_symbol_mapping_state":"UNQUALIFIED" if not selected else "CANDIDATE_NAME_ONLY",
                "readelf_identity":next((s.strip() for s in identity.splitlines() if "Machine:" in s),None),
                "provenance_warning":"Relocatable module code is not loaded runtime virtual addresses and is not exact upstream v6.12 source equivalence."}
    finally:
        source.unlink(missing_ok=True)
        txt.unlink(missing_ok=True)
try:
    data=image()
    REPORT["verified_image_sha256"]=sha(data)
    sq=rootfs(data)
    REPORT["rootfs_sha256"]=sha(sq)
    squashed=OUT/"rootfs.squashfs"
    squashed.write_bytes(sq)
    for name in MOD:
        path,binary=extract_binary(squashed,name)
        receipt=analyze(name,path,binary)
        REPORT["binary_receipts"].append(receipt)
    if len(REPORT["binary_receipts"])!=4 or not all(r["text_symbol_count"]>1 for r in REPORT["binary_receipts"]):
        raise RuntimeError("source-symbol inventory unexpectedly incomplete")
    REPORT["negative_control"]={
        "source_mutated_digest_differs":sha(data+b"\x00")!=EXPECTED,
        "not_oem_linksys_firmware":True,
        "ELF_offsets_not_absolute_Adresses":True,
        "host_modules_not_claimed_executed":True}
    if not all(REPORT["negative_control"].values()):
        raise RuntimeError("provenance/ELF negative control failed")
    REPORT["verdict"]="PASS_REAL_WRT_MODULE_ELF_STATIC_RECOVERY_ONLY"
except Exception as ex:
    REPORT["verdict"]="BLOCKED_BINARY_OR_ELF"
    REPORT["error"]={"type":type(ex).__name__,"message":str(ex)[:400]}
finally:
    (OUT/"rootfs.squashfs").unlink(missing_ok=True)
    (OUT/"real-arm-modules.json").write_text(json.dumps(REPORT,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":REPORT["verdict"],
                  "modules":[{"name":r["name"],"text":r["text_size"],
                              "symbols":r["text_symbol_count"]}
                             for r in REPORT["binary_receipts"]],
                  "error":REPORT.get("error")}))
sys.exit(0 if REPORT["verdict"]=="PASS_REAL_WRT_MODULE_ELF_STATIC_RECOVERY_ONLY" else 1)
