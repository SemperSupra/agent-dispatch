#!/usr/bin/env python3
"""Source-pinned combined arm64 Linux/Image + original Go initramfs ABI smoke.

Executes a generic AArch64 QEMU virt machine only. This is NOT a Jetson
motherboard, GPU/driver/secure-boot/physical loadability or flash qualification.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

IMAGE_SHA="d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5"
DTB_SHA="794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0"
ROOTFS_SHA="1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6"
LINUX_REV="adc218676eef25575469234709c2d87185ca223a"
ROOTFS_BUILD_HEAD="8a45cf509adef8f10e675113fa04f6e69cd5a995"
QEMU_PLATFORM="generic ARM virt (PL011), not NVIDIA Tegra210"

def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):
            h.update(block)
    return h.hexdigest()

def admit(path,expected,size=None):
    if not path.is_file() or (size is not None and path.stat().st_size!=size):
        raise ValueError("Missing or wrong size source-controlled input: "+path.name)
    if sha(path)!=expected:
        raise ValueError("Changed exact compiled source binary: "+path.name)

def run_qemu(binary,kernel,initramfs,timeout,logpath):
    argv=[binary,"-machine","virt,gic-version=2","-cpu","cortex-a57",
        "-m","1024","-smp","1","-nodefaults","-nic","none",
        "-nographic","-monitor","none",
        "-serial","stdio","-no-reboot","-kernel",str(kernel),
        "-append","console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init loglevel=5 panic=1"]
    if initramfs is not None:
        argv.extend(["-initrd",str(initramfs)])
    start=time.monotonic()
    proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    elapsed=None
    timedout=False
    try:
        stream,_=proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timedout=True
        proc.terminate()
        try:
            stream,_=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            stream,_=proc.communicate(timeout=5)
    elapsed=time.monotonic()-start
    if len(stream)>512000:
        raise RuntimeError("Unbounded generic virt serial output")
    logpath.write_bytes(stream)
    text=stream.decode("utf-8",errors="replace")
    observed=None
    for line in text.splitlines():
        if '"schema":"cre.jfl.source-controlled-initramfs/1"' in line:
            try:
                observed=json.loads(line)
            except json.JSONDecodeError:
                continue
            break
    return {"argv":argv,"elapsed_host_seconds":round(elapsed,2),
            "host_timeout":timedout,
            "process_exit_after_cleanup":proc.returncode,
            "source_log_sha256":sha(logpath),
            "bytes":len(stream),
            "bounded_console_excerpt":text[:1200],
            "linux_version_observed":bool(re.search(r"Linux version\s+6\.12",text)),
            "pid1_marker_observed":"JFL source-controlled PID1 jfl-mvp-r12 (arm64) online" in text,
            "pid1_machine_record":observed,
            "kernel_panic_observed":"Kernel panic" in text}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--rootfs",type=Path,required=True)
    p.add_argument("--qemu",default="qemu-system-aarch64")
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    verdict={
        "schema":"cre.jfl.arm64-kernel-rootfs-abi-integration/1",
        "pass":False,"fidelity":"F2_REAL_KERNEL_INITRAMFS_ON_GENERIC_VIRT_ONLY",
        "target_platform":"NVIDIA Jetson Nano (NOT BOOTED)",
        "executed_software_platform":QEMU_PLATFORM,
        "physical_jetson_booted":False,
        "tegra210_motherboard_emulated":False,
        "actual_jetson_dtb_applied":False,
        "secure_boot_or_recovery_qualified":False,
        "nvidia_firmware_or_proprietary_payload_used":False,
        "physical_driver_or_gpu_workload_observed":False,
        "generic_cre_vhe_connected":False,
        "source_linux_revision":LINUX_REV,"source_rootfs_build_head":ROOTFS_BUILD_HEAD,
        "rootfs_foundry_content_manifest_candidate":"sha256:161fd7fcbce03f26d8de461e414bf9e548ac7db639f927b90eb5718212238d76",
        "model_artifact_foundry_approved":False
    }
    try:
        kernel=a.kernel/"Image"
        nano_dtb=a.kernel/"tegra210-p3450-0000.dtb"
        initrd=a.rootfs/"initramfs.cpio.gz"
        admit(kernel,IMAGE_SHA,38246912)
        admit(nano_dtb,DTB_SHA,84229)
        admit(initrd,ROOTFS_SHA,748218)
        kv=json.loads((a.kernel/"verdict.json").read_text())
        rv=json.loads((a.rootfs/"verdict.json").read_text())
        if (kv.get("schema")!="cre.jfl.owner-linux-source-built/1" or
            kv.get("pass") is not True or kv.get("source_commit")!=LINUX_REV or
            kv.get("physical_jetson_boot") is not False or
            kv.get("files",{}).get("Image",{}).get("sha256")!=IMAGE_SHA or
            rv.get("schema")!="cre.jfl.original-arm64-minirootfs/1" or
            rv.get("pass") is not True or
            rv.get("files",{}).get("initramfs.cpio.gz",{}).get("sha256")!=ROOTFS_SHA or
            rv.get("physical_jetson_booted") is not False):
            raise ValueError("Actual prior source-build verdict/physical limits mismatch")
        root_blob=gzip.decompress(initrd.read_bytes())
        if not root_blob.startswith(b"070701") or b"TRAILER!!!" not in root_blob:
            raise ValueError("Invalid actual source-controlled cpio initramfs")
        negative_corrupt=False
        try:
            admit(kernel,"0"*64)
        except ValueError:
            negative_corrupt=True
        positive=run_qemu(a.qemu,kernel,initrd,45,a.out/"positive-virt-uart.log")
        negative=run_qemu(a.qemu,kernel,None,12,a.out/"without-initrd-uart.log")
        pid=positive["pid1_machine_record"]
        passed=(negative_corrupt and
                positive["linux_version_observed"] and positive["pid1_marker_observed"] and
                isinstance(pid,dict) and
                pid.get("schema")=="cre.jfl.source-controlled-initramfs/1" and
                pid.get("physical_jetson_qualified") is False and
                not negative["pid1_marker_observed"] and
                negative["pid1_machine_record"] is None)
        verdict.update({"pass":passed,
              "compiled_artifacts":{"Image":{"sha256":IMAGE_SHA,"bytes":38246912},
                "tegra210-p3450-0000.dtb":{"sha256":DTB_SHA,"bytes":84229,"applied_to_machine":False},
                "initramfs.cpio.gz":{"sha256":ROOTFS_SHA,"bytes":748218}},
              "negative_changed_kernel_sha_refused":negative_corrupt,
              "native_generic_virt_positive":positive,
              "native_no_initrd_negative":negative,
              "verdict":"GENERIC_AARCH64_KERNEL_AND_ORIGINAL_PID1_ABI_PASS" if passed else "BOOT_OR_ABI_UNQUALIFIED"})
    except Exception as e:
        verdict["error"]=str(e)
    (a.out/"verdict.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:verdict.get(k) for k in
         ("pass","verdict","native_generic_virt_positive","native_no_initrd_negative","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
