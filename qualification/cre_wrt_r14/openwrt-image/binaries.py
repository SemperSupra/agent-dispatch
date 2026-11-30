#!/usr/bin/env python3
"""Mine real official WRT3200ACM OpenWrt kernel/module/firmware artifacts.

Exact official checksum text and image bytes are checked; only derived digests
and path metadata are saved. The source tar is never unpacked to host paths.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from urllib.request import Request,urlopen

RELEASE="25.12.5"
TARGET="mvebu/cortexa9"
NAME=f"openwrt-{RELEASE}-mvebu-cortexa9-linksys_wrt3200acm-squashfs-sysupgrade.bin"
BASE=f"https://downloads.openwrt.org/releases/{RELEASE}/targets/{TARGET}/"
MAX_IMAGE=80_000_000
OUT=Path(os.getenv("CRE_OPENWRT_IMAGE_EVIDENCE","/tmp/cre-openwrt-r14"))
OUT.mkdir(parents=True,exist_ok=True)
report={
 "schema":"cre-wrt-r14-real-openwrt-executable-inventory-v1",
 "source_release":RELEASE,"target":"linksys_wrt3200acm",
 "image_url":BASE+NAME,"checksum_manifest_url":BASE+"sha256sums",
 "claim_ceiling":"OFFICIAL_OPENWRT_ARTIFACT_AND_BINARY_INVENTORY_ONLY",
 "wrt_oem_firmware_identified":False,"firmware_executed":False,
 "physical_router_used":False,"native_cre_runtime_connected":False,
 "verdict":"NOT_RUN","payloads":[],"module_inventory":[],"firmware_inventory":[]
}

def get(url,limit,agent="CRE-WRT-R14-official-image/1"):
    req=Request(url,headers={"User-Agent":agent})
    with urlopen(req,timeout=90) as s:
        data=s.read(limit+1)
    if len(data)>limit or not data:
        raise ValueError("download outside bound")
    return data
def sha(x):return hashlib.sha256(x).hexdigest()

def extract_checksum(text):
    for line in text.splitlines():
        match=re.match(r"^([a-fA-F0-9]{64})\s+\*?(.+?)\s*$",line)
        if match and match.group(2).lstrip("./")==NAME:
            return match.group(1).lower()
    raise RuntimeError("specific target image absent from official checksum manifest")

def paths_from_squashfs(image_path):
    cmd=["unsquashfs","-l","-no-progress",str(image_path)]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=70)
    if p.returncode:
        raise RuntimeError("squashfs inventory failed: "+p.stderr[-300:])
    paths=[]
    for raw in p.stdout.splitlines():
        if "squashfs-root/" not in raw:continue
        name=raw.split("squashfs-root/",1)[1].strip()
        if name and not name.endswith("/"):paths.append(name)
    return sorted(set(paths))

def cat(image_path,path):
    # unsquashfs -cat addresses only the exact listed path, never extracts
    # arbitrary tar entries or writes untrusted file paths to host filesystem.
    if not (path.startswith("lib/modules/") or path.startswith("lib/firmware/")):
        raise ValueError("path outside qualified donor classes")
    p=subprocess.run(["unsquashfs","-cat","-no-progress",str(image_path),path],
                     capture_output=True,timeout=50)
    if p.returncode or not p.stdout or len(p.stdout)>8_000_000:
        raise RuntimeError("unable to read bounded executable/firmware file")
    return p.stdout

def is_module(p):
    return bool(re.search(r"\.ko(?:\.(?:gz|xz|zst))?$",p))

try:
    checksums=get(BASE+"sha256sums",500_000).decode("utf-8")
    expected=extract_checksum(checksums)
    report["expected_checksum"]=expected
    report["sha256sums_sha256"]=sha(checksums.encode())
    data=get(BASE+NAME,MAX_IMAGE)
    actual=sha(data)
    if actual!=expected:
        raise RuntimeError("official OpenWrt image SHA256 mismatch")
    report["image"]={"name":NAME,"bytes":len(data),"sha256":actual,
                     "checksum_matching_official_manifest":True}
    changed=bytearray(data[:100])
    changed[-1]^=0x01
    report["negative_mutated_prefix_differs"]=sha(changed)!=sha(data[:100])
    if not report["negative_mutated_prefix_differs"]:
        raise RuntimeError("checksum bit-flip negative control broken")
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:*") as archive:
        members=archive.getmembers()
        if len(members)>30:
            raise RuntimeError("unexpected large sysupgrade member count")
        report["tar_members"]=[{"name":m.name,"size":m.size,"regular_file":m.isfile()}
                                for m in members]
        roots=[m for m in members if m.isfile() and re.search(r"/root(?:fs)?$",m.name)]
        kernels=[m for m in members if m.isfile() and m.name.endswith("/kernel")]
        if len(roots)!=1 or len(kernels)>1:
            raise RuntimeError("expected exactly one rootfs member in sysupgrade tar")
        root=roots[0]
        stream=archive.extractfile(root)
        payload=stream.read(MAX_IMAGE+1)
        if len(payload)>MAX_IMAGE:
            raise RuntimeError("rootfs exceeds budget")
        report["payloads"].append({"kind":"rootfs","source_tar_member":root.name,
                                   "bytes":len(payload),"sha256":sha(payload),
                                   "format_magic_hex":payload[:4].hex()})
        if kernels:
            kernel=archive.extractfile(kernels[0]).read(20_000_001)
            if len(kernel)>20_000_000:
                raise RuntimeError("kernel member exceeds size")
            report["payloads"].append({"kind":"kernel","source_tar_member":kernels[0].name,
                                       "bytes":len(kernel),"sha256":sha(kernel),
                                       "format_magic_hex":kernel[:4].hex()})
    if payload[:4]!=b"hsqs":
        raise RuntimeError("target root member is not direct squashfs image")
    image_path=OUT/"guest-rootfs.squashfs"
    image_path.write_bytes(payload)
    paths=paths_from_squashfs(image_path)
    modules=[p for p in paths if p.startswith("lib/modules/") and is_module(p)]
    firmwares=[p for p in paths if p.startswith("lib/firmware/") and
               (p.endswith((".bin",".fw",".hcd",".ucode")))]
    report["rootfs_entries"]=len(paths)
    report["module_inventory"]=modules
    report["firmware_inventory"]=firmwares
    report["module_count"]=len(modules)
    report["firmware_file_count"]=len(firmwares)
    names=("mvneta","mvmdio","mv88e6","mwlwifi","mwifiex","mvebu",
           "marvell","sdhci","pca963","tmp421","nand","uart","i2c")
    targets=[p for p in modules if any(n in p.lower() for n in names)][:24]
    radio=[p for p in firmwares if any(n in p.lower() for n in ("mwl","88w","sd8887","mrvl"))][:8]
    report["sample_binary_digests"]=[]
    for p in targets+radio:
        try:
            binary=cat(image_path,p)
            report["sample_binary_digests"].append({
                "rootfs_path":p,"bytes":len(binary),"sha256":sha(binary),
                "is_module":is_module(p)})
        except Exception as exc:
            report["sample_binary_digests"].append({
                "rootfs_path":p,"error_class":type(exc).__name__})
    report["built_in_driver_warning"]="Absence of .ko does not imply absent functionality: kernel drivers may be built-in."
    report["verdict"]="PASS_REAL_OPENWRT_BINARY_INVENTORY_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED_ACQUISITION_OR_LAYOUT"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:500]}
finally:
    if (OUT/"guest-rootfs.squashfs").exists():
        (OUT/"guest-rootfs.squashfs").unlink()
    (OUT/"wrt-openwrt-binaries.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"modules":report.get("module_count"),
                  "firmware":report.get("firmware_file_count"),
                  "samples":len(report.get("sample_binary_digests",[])),
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_REAL_OPENWRT_BINARY_INVENTORY_ONLY" else 1)
