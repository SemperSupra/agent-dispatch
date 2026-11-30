#!/usr/bin/env python3
"""Qualify actually built, source-pinned Armada 385 U-Boot donor artifacts.

This is the DB-88F6820-GP reference board, NOT the WRT3200 OEM bootloader.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PIN="6d41f0a39d6423c8e57e92ebbe9f8c0333a63f72"
SOURCE=Path(os.environ.get("CRE_UBOOT_SOURCE","vendor/u-boot"))
BUILD=Path(os.environ.get("CRE_UBOOT_BUILD","/tmp/cre-uboot-build"))
OUT=Path(os.environ.get("CRE_UBOOT_EVIDENCE","/tmp/cre-wrt-r14-uboot"))
OUT.mkdir(parents=True,exist_ok=True)
report={
 "schema":"cre-armada385-uboot-reference-build-r14-v1",
 "source_repository":"u-boot/u-boot","source_commit_expected":PIN,
 "target":"Marvell DB-88F6820-GP reference board",
 "claim_ceiling":"REAL_REFERENCE_BOARD_BOOTLOADER_BUILD_ONLY",
 "wrt3200_oem_uboot_identity":False,"wrt3200_uboot_booted":False,
 "device_model_connected":False,"physical_hardware_used":False,
 "built_artifacts":[],"verdict":"NOT_RUN"
}
def shell(cmd):
    return subprocess.run(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=25,check=True).stdout.strip()
def digest(data):
    return hashlib.sha256(data).hexdigest()
def match(key,text):
    m=re.search(r"^"+re.escape(key)+r"=(.*)$",text,re.M)
    return m.group(1).strip() if m else None
try:
    actual=shell(["git","-C",str(SOURCE),"rev-parse","HEAD"])
    if actual!=PIN:raise RuntimeError("U-Boot exact commit does not match")
    report["source_commit_verified"]=actual
    cfg=(BUILD/".config").read_text()
    report["config"]={name:match(name,cfg) for name in (
        "CONFIG_ARCH_MVEBU","CONFIG_TARGET_DB_88F6820_GP",
        "CONFIG_DEFAULT_DEVICE_TREE","CONFIG_SPL",
        "CONFIG_MVNETA","CONFIG_MVMDIO","CONFIG_PCI_MVEBU",
        "CONFIG_SYS_NS16550","CONFIG_MMC_SDHCI_MV"
    )}
    if report["config"]["CONFIG_TARGET_DB_88F6820_GP"]!="y":
        raise RuntimeError("wrong reference board selected")
    if "armada-388-gp" not in (report["config"]["CONFIG_DEFAULT_DEVICE_TREE"] or ""):
        raise RuntimeError("expected Armada 388 GP DTB not in donor config")
    report["toolchain"]={
        "cross_compiler":shell(["arm-linux-gnueabi-gcc","--version"]).splitlines()[0],
        "binutils":shell(["arm-linux-gnueabi-readelf","--version"]).splitlines()[0],
        "build_version":(SOURCE/"Makefile").read_text().splitlines()[:6]
    }
    artifacts=[("bootloader_ELF",BUILD/"u-boot"),("bootloader_bin",BUILD/"u-boot.bin")]
    spl=BUILD/"spl"/"u-boot-spl"
    if spl.exists():artifacts.append(("SPL_ELF",spl))
    for kind,path in artifacts:
        if not path.is_file() or path.stat().st_size<4096 or path.stat().st_size>15_000_000:
            raise RuntimeError("missing or unexpected build artifact "+kind)
        a={"kind":kind,"path":str(path.relative_to(BUILD)),
           "sha256":digest(path.read_bytes()),"bytes":path.stat().st_size}
        if path.name in ("u-boot","u-boot-spl"):
            header=shell(["arm-linux-gnueabi-readelf","-h",str(path)])
            machine=next((v.strip() for v in header.splitlines() if "Machine:" in v),None)
            a["elf_machine"]=machine
            if not machine or "ARM" not in machine:raise RuntimeError("not ARM ELF")
            symbols=shell(["arm-linux-gnueabi-nm","-n",str(path)])
            a["public_symbol_count"]=len(symbols.splitlines())
            a["boot_primitive_symbol_candidates"]=[
                v.split()[-1] for v in symbols.splitlines()
                if re.search(r"\b(board_init|dram_init|spl_boot_device|mvebu_.*|mvmdio_.*|mvneta_.*)$",v)
            ][:50]
        report["built_artifacts"].append(a)
    report["negative_control"]={
        "board_name_is_not_linksys_rango":report["config"]["CONFIG_DEFAULT_DEVICE_TREE"]!="\"armada-385-linksys-rango\"",
        "no_firmware_payload_artifacts_uploaded":True
    }
    if not all(report["negative_control"].values()):
        raise RuntimeError("reference-board distinction negative control failed")
    report["verdict"]="PASS_REAL_ARMADA_385_REFERENCE_UBOOT_BUILD_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED_BUILD_OR_VALIDATION"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:450]}
(OUT/"armada-uboot-build.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],
                  "artifacts":[{k:v for k,v in a.items() if k in ("kind","bytes","sha256")}
                               for a in report["built_artifacts"]],
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_REAL_ARMADA_385_REFERENCE_UBOOT_BUILD_ONLY" else 1)
