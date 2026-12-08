#!/usr/bin/env python3
"""Build a radio-excluded OpenWrt target package composition using a pinned ImageBuilder.

All archives and generated images remain in runner scratch space. Only derived
identities and checks are retained. This is not a native source rebuild, a
complete blob-free system claim, a tested boot image, or authorization to flash.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

VER="25.12.5"
NAME="openwrt-imagebuilder-"+VER+"-mvebu-cortexa9.Linux-x86_64"
URL="https://downloads.openwrt.org/releases/"+VER+"/targets/mvebu/cortexa9/"+NAME+".tar.zst"
PIN="2aa43dd6743868ee2cbc0db15623835cdf908876911e6eae95fb8af4bcc84da2"
EXCLUDED=("kmod-mwlwifi","mwlwifi-firmware-88w8964","kmod-mwifiex-sdio","kmod-mwifiex","kmod-btmrvl","mwifiex-sdio-firmware")
ROOT=Path(os.environ["RUNNER_TEMP"])/"wrt-wave6-host-only"
OUT=Path("out-host-only")
OUT.mkdir(exist_ok=True)
report={"schema":"rdte.openwrt-radio-excluded-host-composition/1","profile":"linksys_wrt3200acm",
        "release":VER,"imagebuilder_sha256_expected":PIN,
        "claim_ceiling":"TARGET_HOST_PACKAGE_COMPOSITION_AND_RADIO_PAYLOAD_EXCLUSION_ONLY",
        "full_source_rebuild":False,"all_vendor_blobs_absent":False,
        "boot_qualified":False,"firmware_replaced":False,"physical_device_accessed":False,
        "device_write":False,"release_admissible":False,"verdict":"NOT_RUN"}

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()

def cmd(args,cwd=None,timeout=180):
    subprocess.run(args,cwd=cwd,check=True,timeout=timeout)

def warning_marker_matches(archive, members, expected):
    marker_path="etc/rdte/HOST_ONLY_NOT_FOR_FLASH.json"
    matches=[m for m in members if m.name.removeprefix("./").lstrip("/")==marker_path]
    if len(matches)!=1 or not matches[0].isreg() or matches[0].size!=len(expected):
        return False
    with archive.extractfile(matches[0]) as marker_file:
        return marker_file.read(len(expected)+1)==expected

def main():
    ROOT.mkdir()
    report["stage"]="acquisition"
    archive=ROOT/(NAME+".tar.zst")
    cmd(["curl","-fL","--connect-timeout","20","--max-time","150",URL,"-o",str(archive)],timeout=160)
    actual=sha(archive)
    if not (actual==PIN):
        raise ValueError("ImageBuilder identity mismatch")
    report["imagebuilder_sha256"]=actual
    report["stage"]="unpack"
    cmd(["tar","--use-compress-program=unzstd","-xf",str(archive)],cwd=ROOT,timeout=100)
    ib=ROOT/NAME
    marker=ROOT/"overlay/etc/rdte"
    marker.mkdir(parents=True)
    warning=(json.dumps({"radio_excluded":True,"test_only":True,"physical_write_authority":"DENIED"})+"\n").encode("utf-8")
    (marker/"HOST_ONLY_NOT_FOR_FLASH.json").write_bytes(warning)
    report["stage"]="compose"
    # Exclude target radio drivers and their known firmware packages. Do not
    # force dependency resolution; if unavailable or reintroduced, fail closed.
    with (ROOT/"composition.log").open("w") as log:
        proc=subprocess.run(["make","image","PROFILE=linksys_wrt3200acm","PACKAGES="+" ".join("-"+p for p in EXCLUDED),"FILES="+str(ROOT/"overlay")],
                            cwd=ib,stdout=log,stderr=subprocess.STDOUT,timeout=650)
    if proc.returncode:
        # Keep a bounded public diagnostic, not package/image contents.
        lines=(ROOT/"composition.log").read_text(errors="replace").splitlines()
        report["compose_exit"]=proc.returncode
        report["diagnostic_tail"]=[s[:250] for s in lines[-12:]]
        raise RuntimeError("ImageBuilder composition failed")
    report["stage"]="inspect"
    dest=ib/"bin/targets/mvebu/cortexa9"
    rootfs=list(dest.glob("*wrt3200acm*targz-rootfs.tar.gz"))
    if not (len(rootfs)==1):
        raise ValueError("expected one target rootfs archive")
    manifest=list(dest.glob("*wrt3200acm*.manifest"))
    if not (len(manifest)==1):
        raise ValueError("expected one target package manifest")
    packages={line.split()[0] for line in manifest[0].read_text().splitlines() if line.strip()}
    reintroduced=sorted(set(EXCLUDED)&packages)
    report["excluded_packages_reintroduced"]=reintroduced
    if not (not reintroduced):
        raise ValueError("excluded radio package reintroduced")
    if not ("kmod-dsa-mv88e6xxx" in packages):
        raise ValueError("target switch package absent")
    with tarfile.open(rootfs[0],"r:gz") as t:
        members=t.getmembers()
        names={m.name.removeprefix("./").lstrip("/") for m in members}
        marker_present=warning_marker_matches(t,members,warning)
    radio=[n for n in names if "firmware/" in n.lower() and any(x in n.lower() for x in ("88w8964","w8964","sd8887","sd8997"))]
    report["target_radio_payloads_present"]=sorted(radio)
    if not (not radio and marker_present):
        raise ValueError("radio payload exclusion or marker failed")
    report.update({"package_count":len(packages),"target_switch_package_present":True,
                   "test_marker_present":True,"rootfs_sha256":sha(rootfs[0]),
                   "package_manifest_sha256":sha(manifest[0]),"excluded_packages":list(EXCLUDED),
                   "stage":"complete","verdict":"PASS_RADIO_EXCLUDED_TARGET_HOST_COMPOSITION"})
try:
    main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
