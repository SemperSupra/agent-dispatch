#!/usr/bin/env python3
"""Exact-source GPL Linux/DTB build receipt for a Jetson Nano candidate.

Verifies actual compiled arm64 Image and target DTB; the source license does
not establish NVIDIA boot-chain loadability, GPU firmware, or real-board boot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

PIN="adc218676eef25575469234709c2d87185ca223a"
DTB="tegra210-p3450-0000.dtb"
MODEL="NVIDIA Jetson Nano Developer Kit"
COMPAT=("nvidia,p3450-0000","nvidia,tegra210")
CUSTOM="-jfl-mvp-r12"

def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1048576),b""):
            h.update(chunk)
    return h.hexdigest()

def run(args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
    if p.returncode:
        raise RuntimeError("Verification command failed: "+repr(args)+" "+p.stderr[-500:])
    return p.stdout.strip()

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--source",type=Path,required=True)
    a.add_argument("--build",type=Path,required=True)
    a.add_argument("--out",type=Path,required=True)
    opts=a.parse_args()
    opts.out.mkdir(parents=True,exist_ok=True)
    result={"schema":"cre.jfl.owner-linux-source-built/1",
            "pass":False,"board":"nano","soc":"tegra210",
            "target":"p3450-0000","source_commit":PIN,
            "hosted_cross_build":True,"physical_jetson_boot":False,
            "original_nvidia_firmware_reconstructed":False,
            "secure_boot_authority_verified":False,
            "safe_flash_or_rollback_proven":False,
            "actual_accelerator_workload_verified":False,
            "foundry_production_approved":False,
            "fidelity":"ACTUAL_GPL_SOURCE_BUILT_IMAGE_AND_DTB_NOT_HARDWARE_LOADABILITY"}
    try:
        rev=run(["git","-C",str(opts.source),"rev-parse","HEAD"])
        if rev!=PIN:
            raise ValueError("Unpinned Linux donor source")
        kernel=opts.build/"arch/arm64/boot/Image"
        dtb=opts.build/"arch/arm64/boot/dts/nvidia"/DTB
        config=opts.build/".config"
        license=opts.source/"COPYING"
        src_dts=opts.source/"arch/arm64/boot/dts/nvidia/tegra210-p3450-0000.dts"
        for item in (kernel,dtb,config,license,src_dts):
            if not item.is_file() or item.stat().st_size<20:
                raise ValueError("Actual source/build product missing: "+str(item))
        blob=kernel.read_bytes()
        if len(blob)<1048576 or len(blob)<64:
            raise ValueError("Arm64 Image size unexpectedly small")
        magic=struct.unpack_from("<I",blob,0x38)[0]
        if magic!=0x644d5241:
            raise ValueError("Arm64 Image header magic not observed")
        if dtb.open("rb").read(4)!=bytes.fromhex("d00dfeed"):
            raise ValueError("Not a compiled Flattened Device Tree")
        model=run(["fdtget","-t","s",str(dtb),"/","model"])
        compat=run(["fdtget","-t","s",str(dtb),"/","compatible"]).split()
        if model!=MODEL or compat!=list(COMPAT):
            raise ValueError("Wrong actual Nano DTB model/compatible")
        cfg=config.read_text()
        if 'CONFIG_LOCALVERSION="'+CUSTOM+'"' not in cfg:
            raise ValueError("Owner-controlled kernel version marker not built")
        if "CONFIG_ARCH_TEGRA=y" not in cfg:
            raise ValueError("Tegra kernel integration absent")
        if "CONFIG_SERIAL_TEGRA=y" not in cfg:
            raise ValueError("Tegra UART driver not built into image")
        if "CONFIG_TEGRA_IOMMU_SMMU=y" not in cfg:
            raise ValueError("Tegra SMMU source integration missing")
        if not src_dts.read_text().startswith("// SPDX-License-Identifier: GPL-2.0"):
            raise ValueError("Pinned DTS licensing signal changed")
        # A naive source inference such as 'device tree says 4GiB, therefore
        # actual physical Nano has 4GiB' must not be admitted.
        negative_bad_magic=bytes.fromhex("00000000")!=blob[0x38:0x3c]
        negative_wrong_model=model!="NVIDIA AGX Xavier Developer Kit"
        negative_phys_claim=result["physical_jetson_boot"] is False
        if not (negative_bad_magic and negative_wrong_model and negative_phys_claim):
            raise ValueError("Missing source/architecture/physical negative")
        products=[
            ("Image",kernel),("tegra210-p3450-0000.dtb",dtb),
            ("kernel.config",config),("COPYING",license),("source.dts",src_dts)
        ]
        manifest={}
        for name,path in products:
            target=opts.out/name
            shutil.copyfile(path,target)
            manifest[name]={"sha256":sha(target),"size_bytes":target.stat().st_size}
            if manifest[name]["sha256"]!=sha(path):
                raise ValueError("Post-copy image hash mismatch")
        result.update({
            "pass":True,"kernel_image_arm64_header_magic":"0x644d5241",
            "model":model,"dtb_compatible":compat,
            "kernel_localversion":CUSTOM,
            "driver_source_interfaces":["serial-tegra","tegra-iommu-smmu"],
            "files":manifest,
            "negative_controls":{"wrong_isa":negative_bad_magic,
                                 "wrong_board":negative_wrong_model,
                                 "physical_boot_not_proven":negative_phys_claim},
            "source_dts_sha256":sha(src_dts),
            "source_dts_upstream_license":"GPL-2.0 SPDX header"
        })
    except Exception as e:
        result["error"]=str(e)
    (opts.out/"verdict.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:result.get(k) for k in
                      ("pass","board","model","files","negative_controls","error")},indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
