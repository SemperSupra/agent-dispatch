#!/usr/bin/env python3
"""JFL R13 real ARM64 Linux Image + original Go PID1 under generic QEMU virt.

This is software-model *system-mode* boot qualification. It does NOT boot a
Jetson Nano board, exercise Tegra peripherals, recover NVIDIA firmware, or
establish physical loadability or a usable production OS.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

KERNEL_SHA="d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5"
KERNEL_BYTES=38246912
DTB_SHA="794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0"
DTB_BYTES=84229
ROOTFS_SHA="1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6"
ROOTFS_BYTES=748218
LINUX_COMMIT="adc218676eef25575469234709c2d87185ca223a"
POSITIVE_MARKER="JFL source-controlled PID1 jfl-mvp-r12 (arm64) online"
SCHEMA="cre.jfl.original-arm64-systemboot/1"
CAPTURE_BYTES=1024*1024

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            h.update(block)
    return h.hexdigest()

def required(root,filename):
    matches=[f for f in root.rglob(filename) if f.is_file()]
    if len(matches)!=1:
        raise ValueError("Expected exactly one "+filename+" in "+str(root))
    return matches[0]

def load(root):
    return json.loads(required(root,"verdict.json").read_text())

def original_sources(kernel,rootfs):
    image=required(kernel,"Image")
    dtb=required(kernel,"tegra210-p3450-0000.dtb")
    archive=required(rootfs,"initramfs.cpio.gz")
    k=load(kernel)
    r=load(rootfs)
    expected={
      "Image":(image,KERNEL_SHA,KERNEL_BYTES),
      "tegra210-p3450-0000.dtb":(dtb,DTB_SHA,DTB_BYTES),
      "initramfs.cpio.gz":(archive,ROOTFS_SHA,ROOTFS_BYTES)
    }
    for name,(path,digest,size) in expected.items():
        if path.stat().st_size!=size or sha(path)!=digest:
            raise ValueError("Mismatch actual raw original GPL ARM64 input: "+name)
        manifest=k if name!="initramfs.cpio.gz" else r
        files=manifest.get("files",{})
        datum=files.get(name,{})
        observed_size=datum.get("size_bytes",datum.get("size"))
        if datum.get("sha256")!=digest or observed_size!=size:
            raise ValueError("Source-manifest mismatch: "+name)
    if (k.get("schema")!="cre.jfl.owner-linux-source-built/1" or
        k.get("source_commit")!=LINUX_COMMIT or k.get("board")!="nano" or
        k.get("physical_jetson_boot") is not False or
        k.get("pass") is not True):
        raise ValueError("Upstream exact pinned GPL kernel provenance invalid")
    if (r.get("schema")!="cre.jfl.original-arm64-minirootfs/1" or
        r.get("pass") is not True or
        r.get("physical_jetson_booted") is not False or
        r.get("nvidia_proprietary_binary_included") is not False):
        raise ValueError("Original AArch64 source-owned initramfs provenance invalid")
    if image.read_bytes()[0x38:0x3c]!=bytes.fromhex("41524d64"):
        raise ValueError("Invalid raw AArch64 Linux Image header magic")
    if dtb.read_bytes()[:4]!=bytes.fromhex("d00dfeed"):
        raise ValueError("Invalid Nano FDT header")
    return image,dtb,archive

def run_arm(qemu,image,initramfs,entry_name,max_seconds,out):
    name="positive" if entry_name=="/init" else "negative-missing-init"
    args=[
        qemu,"-accel","tcg","-machine","virt","-cpu","cortex-a57",
        "-nodefaults","-nic","none",
        "-smp","1","-m","1024","-display","none","-monitor","none",
        "-serial","stdio","-no-reboot","-kernel",str(image),
        "-initrd",str(initramfs),"-append",
        "console=ttyAMA0,115200 earlycon=pl011,0x09000000 loglevel=5 panic=1 rdinit="+entry_name
    ]
    proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    timed_out=False
    try:
        data,_=proc.communicate(timeout=max_seconds)
    except subprocess.TimeoutExpired:
        timed_out=True
        proc.terminate()
        try:
            data,_=proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            data,_=proc.communicate(timeout=3)
    if len(data)>CAPTURE_BYTES:
        raise RuntimeError("Unbounded emulated serial output in "+name)
    path=out/(name+"-uart.txt")
    path.write_bytes(data)
    text=data.decode("utf-8",errors="replace")
    markers={
        "linux_kernel_boot_output":bool(re.search(r"(?m)Linux version \d+",text)),
        "source_controlled_pid1_marker":POSITIVE_MARKER in text,
        "source_controlled_pid1_json":'"schema":"cre.jfl.source-controlled-initramfs/1"' in text,
        "kernel_panic_seen":("Kernel panic" in text),
        "source_runtime_mount_attempt_visible":("JFL_P1_MOUNT_UNAVAILABLE" in text)
    }
    return {
        "arm":name,"machine":"qemu-virt","cpu":"cortex-a57",
        "software_accelerator":"tcg","requested_init":entry_name,
        "host_observation_timeout_seconds":max_seconds,
        "timed_out_before_cleanup":timed_out,
        "qemu_exit_after_cleanup":proc.returncode,
        "uart_sha256":sha(path),"uart_bytes":len(data),
        "markers":markers,"uart_last_3000":text[-3000:]
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--rootfs",type=Path,required=True)
    p.add_argument("--qemu",default="qemu-system-aarch64")
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    result={
        "schema":SCHEMA,"pass":False,"verdict":"NOT_RUN",
        "software_cpu_and_board":"QEMU_ARM_VIRT_TCG_NOT_NANO",
        "actual_source_compiled_arm64_linux":False,
        "actual_source_compiled_go_pid1":False,
        "tegra210_soc_emulation_exercised":False,
        "nano_dtb_passed_to_generic_virt":False,
        "nvidia_vendor_binary_executed":False,
        "physical_jetson_booted":False,
        "real_hardware_loadability":False,
        "safe_flash_or_recovery_proven":False,
        "real_gpu_accelerator_emulated":False,
        "generic_cre_runtime_admitted":False,
        "foundry_production_approved":False
    }
    try:
        image,dtb,archive=original_sources(a.kernel,a.rootfs)
        result.update({"actual_source_compiled_arm64_linux":True,
            "actual_source_compiled_go_pid1":True,
            "inputs":{"linux_image_sha256":KERNEL_SHA,
                      "nano_dtb_sha256":DTB_SHA,
                      "original_initramfs_sha256":ROOTFS_SHA,
                      "linux_revision":LINUX_COMMIT}})
        positive=run_arm(a.qemu,image,archive,"/init",28,a.out)
        negative=run_arm(a.qemu,image,archive,"/__never_existing_jfl_init",12,a.out)
        result["arms"]=[positive,negative]
        pos=positive["markers"]
        neg=negative["markers"]
        result["checks"]={
            "positive_linux_kernel_reached":pos["linux_kernel_boot_output"],
            "positive_guest_go_pid1_executed":pos["source_controlled_pid1_marker"] and pos["source_controlled_pid1_json"],
            "negative_no_go_pid1_execution":not neg["source_controlled_pid1_marker"] and not neg["source_controlled_pid1_json"],
            "negative_kernel_still_executed":neg["linux_kernel_boot_output"],
            "source_inputs_pin_verified":True,
            "physical_jetson_not_claimed":result["physical_jetson_booted"] is False
        }
        result["pass"]=all(result["checks"].values())
        result["verdict"]=("REAL_SOURCE_LINUX_AND_PID1_EXECUTED_ON_GENERIC_QEMU_VIRT"
            if result["pass"] else "SOFTWARE_BOOT_INCOMPLETE_OR_NEGATIVE_NOT_ADMITTED")
    except Exception as exc:
        result["error"]=str(exc)
        result["verdict"]="NATIVE_BOOT_FAILED_OR_UNQUALIFIED"
    (a.out/"verdict.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result.get(k) for k in
           ("pass","verdict","checks","error")},sort_keys=True,indent=2))
    if result.get("arms"):
        print(json.dumps([{"arm":x["arm"],"markers":x["markers"],
                         "uart_bytes":x["uart_bytes"],
                         "last_output":x["uart_last_3000"][-500:]}
                          for x in result["arms"]],indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
