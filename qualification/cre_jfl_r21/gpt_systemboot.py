#!/usr/bin/env python3
"""JFL R21: source-built Linux disk-root boot from actual Nano-shaped GPT disk.

Real synthetic GPT APP #1 and TBC/LNX/DTB fake source boot-stage partitions.
Host independently protects all non-APP bytes; actual GPL AArch64 Linux and
source-Go PID1 boot ext4 APP as generic QEMU ARM virt virtio-blk, no initrd.

This test deliberately exposes a model blind spot: corrupting a synthetic
vendor boot-stage does not prevent generic virt Linux from booting. The HOST
outside-APP critic must reject that false firmware-boot interpretation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
import sys
import tempfile

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"cre_jfl_r20"))
import disk_root_qualify as rootboot
import nano_gpt_app as layout

APP_START=32768
APP_SECTORS=262144
WHOLE_BYTES=256*1024*1024
BOOTPARTS={"TBC":(2048,128),"LNX":(4096,256),"DTB":(6144,512)}
POSITIVE="JFL_R19_ORIGINAL_SD_MARKER_OK"
BAD_MARKER="JFL_R21_ADVERSARIAL_CONTENT"

def image(folder,name,guest,marker):
    files=folder/("source-"+name)
    for d in ("etc/jfl-hil","boot/extlinux","sbin","dev","proc","sys",
              "mnt/jfl-sd","run","tmp"):
        (files/d).mkdir(parents=True,exist_ok=True)
    (files/"etc/jfl-hil/synthetic-marker").write_text(marker+"\n")
    (files/"boot/extlinux/extlinux.conf").write_text(
        "DEFAULT synthetic-only\nLABEL synthetic-only\n LINUX /boot/Image\n")
    init=files/"sbin/init"
    init.write_bytes(guest)
    init.chmod(0o755)
    raw=folder/(name+".img")
    with raw.open("wb") as w:w.truncate(WHOLE_BYTES)
    partitions=[(APP_START,APP_SECTORS,"APP"),
                *[(start,count,label) for label,(start,count) in BOOTPARTS.items()]]
    script="label: gpt\nunit: sectors\n\n"+"\n".join(
        "start="+str(start)+", size="+str(count)+", type="+layout.APP_TYPE+", name="+label
        for start,count,label in partitions)+"\n"
    rootboot.run(["sfdisk","--quiet",str(raw)],stdin=script.encode())
    rootboot.run(["mkfs.ext4","-F","-q","-b","4096",
        "-E",f"offset={APP_START*512}","-d",str(files),
        str(raw),str(APP_SECTORS//8)],timeout=120)
    with raw.open("r+b") as output:
        for label,(start,_) in BOOTPARTS.items():
            output.seek(start*512)
            output.write(("R21_ORIGINAL_SYNTHETIC_GPT_BOOTSTAGE_"+label).encode())
    geo=layout.app_geometry(raw)
    if (geo["start_bytes"]!=APP_START*512 or
        geo["length_bytes"]!=APP_SECTORS*512 or
        geo["partition_count"]!=4):
        raise RuntimeError("actual GPT source geometry contradicted")
    fs=folder/(name+".ext4")
    with raw.open("rb") as source,fs.open("wb") as extracted:
        source.seek(APP_START*512)
        for _ in range(APP_SECTORS*512//(4*1024*1024)):
            extracted.write(source.read(4*1024*1024))
    # Independent host source read from actual raw APP bytes, not guest UART.
    marker_observed=rootboot.run(
        ["debugfs","-R","cat /etc/jfl-hil/synthetic-marker",str(fs)])
    if marker_observed.strip()!=marker:
        raise RuntimeError("Actual raw GPT APP and independent debugfs marker differ")
    return {"raw":raw,"raw_sha256":rootboot.donor.digest(raw),
            "gpt":geo,"protected_sha256":layout.protected_regions_hash(raw,geo),
            "host_source_marker":marker_observed.strip(),
            "partition_sha256":rootboot.donor.digest(fs)}

def false_boot_stage_copy(base,positive):
    copy=base/"modified-boot-stage-only.img"
    shutil.copyfile(positive["raw"],copy)
    with copy.open("r+b") as f:
        f.seek(BOOTPARTS["TBC"][0]*512)
        f.write(b"BAD_SYNTHETIC_TBC_FIRMWARE")
    if layout.app_geometry(copy)["start_bytes"]!=positive["gpt"]["start_bytes"]:
        raise RuntimeError("BOOT-stage negative changed GPT APP address")
    if layout.protected_regions_hash(copy,positive["gpt"])==positive["protected_sha256"]:
        raise RuntimeError("Independent host FAILED to detect altered boot-stage")
    return copy

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--go-init",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    out={"schema":"cre.jfl.r21-gpt-app-guest-host-boot/1","pass":False,
         "experiment_level":"SOURCE_BUILT_LINUX_AND_ORIGINAL_SYNTHETIC_NANO_GPT_APP",
         "physical_jetson_tested":False,"nvidia_vendor_firmware_used":False,
         "real_nano_sdmmc_implemented":False,
         "actual_cre_vhe_generic_runtime_connected":False,
         "approved_jetson_sdcard_flash_image_created":False,
         "gpu_accelerator_fidelity":"NOT_TESTED",
         "clock_or_loss_authentication":"UNKNOWN",
         "independent_sensors":["GPT_HOST_SOURCE_TABLE_AND_PROTECTED_BYTE_HASH",
                                "HOST_DEBUGFS_REAL_EXT4_APP",
                                "GUEST_PID1_READ_ONLY_APP_SOURCE",
                                "QEMU_GENERIC_VIRT_UART"],
         "bounded_model_actuators":["SD_BLOCK_PRESENT_OR_REMOVED",
                                    "APP_SOURCE_MARKER_CORRUPTION",
                                    "NON_APP_BOOT_STAGE_BYTE_CORRUPTION"]}
    try:
        kernel=rootboot.donor.kernel(a.kernel)
        guest=a.go_init.read_bytes()
        if (guest[:6]!=bytes.fromhex("7f454c460201") or
            struct.unpack_from("<H",guest,18)[0]!=183 or len(guest)<100000):
            raise ValueError("Not compiled exact original AArch64 Go PID1")
        with tempfile.TemporaryDirectory(prefix="jfl-r21-gpt-") as td:
            base=Path(td)
            positive=image(base,"positive",guest,POSITIVE)
            bad=image(base,"wrong-app-source",guest,BAD_MARKER)
            modified_boot=false_boot_stage_copy(base,positive)
            arms=[
                rootboot.boot(kernel,positive["raw"],a.out,"positive",8),
                rootboot.boot(kernel,None,a.out,"negative-absent-block",5),
                rootboot.boot(kernel,bad["raw"],a.out,"negative-wrong-app-marker",8),
                rootboot.boot(kernel,modified_boot,a.out,"negative-changed-boot-stage",8)
            ]
            yes,missing,wrong,boot_tamper=arms
            good=lambda x:x["guest"] is not None and x["guest"].get("found") is True
            isbad=lambda x:x["guest"] is not None and x["guest"].get("found") is False
            checks={
               "positive_kernel_root_from_true_gpt_ext4_no_initrd":
                   yes["root_mounted_ext4_from_block"] and good(yes) and
                   yes["guest"]["schema"]=="cre.jfl.r20-disk-root-pid1/1" and
                   positive["host_source_marker"]==POSITIVE,
               "missing_entire_disk_prevents_guest_pid1":
                   missing["guest_linux_version_observed"] and
                   missing["guest"] is None and missing["guest_panic"],
               "wrong_app_marker_rejected_by_guest":
                   wrong["root_mounted_ext4_from_block"] and isbad(wrong) and
                   wrong["guest"]["reason"]=="SD_SOURCE_MARKER_CORRUPTED" and
                   bad["host_source_marker"]==BAD_MARKER,
               "boot_stage_tamper_invisible_to_generic_qemu_but_host_detects":
                   good(boot_tamper) and
                   layout.protected_regions_hash(modified_boot,positive["gpt"])!=
                       positive["protected_sha256"],
               "original_gpt_protected_region_intact_after_qemu":
                   layout.protected_regions_hash(positive["raw"],positive["gpt"])==
                       positive["protected_sha256"],
               "exact_gpt_geometry_stable":all(
                   layout.app_geometry(path)["start_bytes"]==positive["gpt"]["start_bytes"]
                   for path in (positive["raw"],bad["raw"],modified_boot)),
               "all_active_arms_no_initramfs":
                   all(x["initramfs_in_qemu_command"] is False for x in arms),
               "no_false_physical_or_generic_cre_claim":
                   all(x["guest"] is None or (
                       x["guest"].get("physical_jetson_booted") is False and
                       x["guest"].get("cre_vhe_runtime_connected") is False and
                       x["guest"].get("actual_tegra_sdmmc") is False)
                       for x in arms)
            }
            out.update({"pass":all(checks.values()),
                        "checks":checks,"arms":arms,
                        "positive_source_gpt":positive["gpt"],
                        "positive_real_gpt_sha256":positive["raw_sha256"],
                        "source_go_sha256":hashlib.sha256(guest).hexdigest(),
                        "source_kernel_sha256":rootboot.SOURCE_KERNEL_SHA,
                        "source_host_ext4_marker":positive["host_source_marker"],
                        "outside_app_sha256":positive["protected_sha256"],
                        "boot_tamper_host_detected_guest_not_detected":
                            checks["boot_stage_tamper_invisible_to_generic_qemu_but_host_detects"],
                        "actual_nvidia_stock_image_processed":False})
    except Exception as exc:
        out["error"]=str(exc)
    (a.out/"gpt-boot-causal-verdict.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    print(json.dumps({key:out.get(key) for key in ("pass","checks","error")},indent=2))
    return 0 if out["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
