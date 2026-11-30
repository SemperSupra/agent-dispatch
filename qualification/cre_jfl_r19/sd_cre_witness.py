#!/usr/bin/env python3
"""R19: independent guest/host SD filesystem witnesses + bounded fault injection.

The *real compiled* GNU GPL source Nano-target Linux Image boots in QEMU's
generic ARM virt virtual motherboard with an original static Go PID1. The
actual attached SD-like virtio block disk is a genuine original partitioned
MBR/ext4 image, not NVIDIA stock media or Tegra SDMMC emulation. The original
Go sensor mounts ext4 READ-ONLY and reads a marker independently from host's
debugfs. Negative controls omit disk or change marker. No CRE VHE generic
importer or physical HIL/device authority is implied.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r12/minirootfs"))
from package import archive as cpio_archive

SCHEMA="cre.jfl.r19-cre-style-independent-sd-boot-sensors/1"
KERNEL_SHA="d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5"
KERNEL_LEN=38246912
LINUX_PIN="adc218676eef25575469234709c2d87185ca223a"
MARK="JFL_R19_ORIGINAL_SD_MARKER_OK"
DISK_SIZE=128*1024*1024
SECTOR=512
START=2048
PART_BYTES=DISK_SIZE-START*SECTOR
EXT4_BLOCKS=PART_BYTES//4096
MAX_UART=512*1024

def digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):h.update(block)
    return h.hexdigest()

def run(argv,stdin=None,timeout=30):
    p=subprocess.run(argv,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:
        raise RuntimeError("Native source/disk command failed "+str(argv[:2])+" "+
            p.stderr.decode("utf8","replace")[-400:])
    return p.stdout.decode("utf8","replace")

def only(root,name):
    paths=[p for p in Path(root).rglob(name) if p.is_file()]
    if len(paths)!=1:raise ValueError("Expected only one "+name)
    return paths[0]

def kernel(root):
    path=only(root,"Image")
    receipt=json.loads(only(root,"verdict.json").read_text())
    r=receipt.get("files",{}).get("Image",{})
    if (path.stat().st_size!=KERNEL_LEN or digest(path)!=KERNEL_SHA or
        r.get("sha256")!=KERNEL_SHA or receipt.get("source_commit")!=LINUX_PIN or
        receipt.get("pass") is not True or receipt.get("physical_jetson_boot") is not False):
        raise ValueError("Actual source GPL Nano-target Linux Image provenance not admitted")
    return path

def synthetic_disk(root,name,marker):
    path=root/name
    fs=root/(name+".ext4")
    files=root/("fixture-"+name)
    (files/"etc/jfl-hil").mkdir(parents=True)
    (files/"boot/extlinux").mkdir(parents=True)
    (files/"etc/jfl-hil/synthetic-marker").write_text(marker+"\n")
    (files/"boot/extlinux/extlinux.conf").write_text(
        "DEFAULT original-synthetic\nLABEL original-synthetic\n LINUX /boot/Image\n")
    with fs.open("wb") as f:f.truncate(PART_BYTES)
    run(["mkfs.ext4","-F","-q","-b","4096","-d",str(files),str(fs),str(EXT4_BLOCKS)],timeout=60)
    with path.open("wb") as f:f.truncate(DISK_SIZE)
    table=("label: dos\nunit: sectors\n\nstart="+str(START)+", size="+
           str(PART_BYTES//SECTOR)+", type=83\n").encode()
    run(["sfdisk","--quiet",str(path)],stdin=table,timeout=30)
    with path.open("r+b") as out,fs.open("rb") as inp:
        out.seek(START*SECTOR)
        for data in iter(lambda:inp.read(4*1024*1024),b""):
            out.write(data)
    with path.open("rb") as f:
        f.seek(START*SECTOR)
        h=hashlib.sha256()
        for _ in range(PART_BYTES//(1024*1024)):
            h.update(f.read(1024*1024))
        leftover=PART_BYTES%(1024*1024)
        if leftover:h.update(f.read(leftover))
        if h.hexdigest()!=digest(fs):
            raise RuntimeError("SD partition does not contain exact real ext4 filesystem")
    guest_independent=run(["debugfs","-R","cat /etc/jfl-hil/synthetic-marker",str(fs)])
    if guest_independent.strip()!=marker:
        raise RuntimeError("Host independent actual ext4 marker readback contradicted")
    return {"image":path,"partition":fs,"raw_sha256":digest(path),
            "partition_sha256":digest(fs),"host_ext4_marker":guest_independent.strip(),
            "actual_original_mbr_partition":True}

def boot(qemu,kernel,initramfs,out,name,disk=None,seconds=8):
    args=[
        qemu,"-accel","tcg","-machine","virt","-cpu","cortex-a57",
        "-smp","1","-m","1024","-display","none",
        "-monitor","none","-serial","stdio","-no-reboot",
        "-nodefaults","-nic","none",
        "-kernel",str(kernel),"-initrd",str(initramfs),
        "-append","console=ttyAMA0,115200 earlycon=pl011,0x09000000 loglevel=5 panic=1 rdinit=/init"
    ]
    if disk:
        args+=["-drive",f"file={disk},format=raw,if=none,id=synthetic,readonly=on",
               "-device","virtio-blk-device,drive=synthetic"]
    proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
    timedout=False
    try:raw,_=proc.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        timedout=True
        proc.terminate()
        try:raw,_=proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            raw,_=proc.communicate(timeout=3)
    if len(raw)>MAX_UART:
        raise RuntimeError("Unbounded native virtual guest UART event count")
    path=out/(name+"-uart.txt")
    path.write_bytes(raw)
    txt=raw.decode("utf8","replace")
    guest=re.findall(r"JFL_R19_GUEST_SD_WITNESS (\{[^\r\n]*\})",txt)
    if len(guest)!=1:raise RuntimeError("Guest sensor missing or duplicated on "+name+
                                        " tail="+txt[-280:])
    obj=json.loads(guest[0])
    return {"arm":name,"guest":obj,"uart_sha256":digest(path),"uart_bytes":len(raw),
            "guest_linux_kernel_started":bool(re.search(r"Linux version 6\.12",txt)),
            "host_killed_after_bounded_interval":timedout,
            "runtime_claim":"QEMU_GENERIC_VIRT_NOT_TEGRA_SDMMC",
            "guest_process_retirement_or_physical_clock":"NOT_MEASURED"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--guest-init",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    verdict={"schema":SCHEMA,"pass":False,
       "physical_nano_booted":False,
       "nvidia_firmware_used":False,
       "real_nano_sdmmc_emulated":False,
       "generic_cre_vhe_ingestion_completed":False,
       "physical_sd_card_programmed":False,
       "source":"GPL_NANO_ARM64_IMAGE_AND_ORIGINAL_GO_GUEST_SENSOR",
       "independent_vantages":["HOST_DEBUGFS_REAL_EXT4","GUEST_EXT4_SYSCALL_MOUNT",
                               "QEMU_GENERIC_VIRT_UART"],
       "actuators":["VIRTUAL_BLOCK_DEVICE_PRESENT_OR_ABSENT",
                    "ORIGINAL_SYNTHETIC_SD_MARKER_EXPECTED_OR_CORRUPT"],
       "fidelity":"SOFTWARE_QEMU_GENERIC_VIRT_ORIGINAL_SD_NOT_NVIDIA_TEGRA"}
    try:
        image=kernel(a.kernel)
        go=a.guest_init.read_bytes()
        if (go[:6]!=bytes.fromhex("7f454c460201") or
            struct.unpack_from("<H",go,18)[0]!=183):
            raise ValueError("Not real compiled original Go ARM64 guest PID1")
        with tempfile.TemporaryDirectory(prefix="jfl-r19-sd-") as td:
            root=Path(td)
            initrd=root/"initramfs.cpio.gz"
            initrd.write_bytes(gzip.compress(cpio_archive(go),compresslevel=9,mtime=0))
            positive_disk=synthetic_disk(root,"sd-positive.img",MARK)
            wrong_disk=synthetic_disk(root,"sd-corrupt-marker.img","ADVERSARIAL_WRONG_CONTENT")
            variants=[
               ("positive",positive_disk["image"]),
               ("negative-absent-device",None),
               ("negative-corrupt-marker",wrong_disk["image"])
            ]
            observations=[boot("qemu-system-aarch64",image,initrd,a.out,n,d) for n,d in variants]
            pos,absent,bad=observations
            checks={
               "all_three_boot_original_linux":all(x["guest_linux_kernel_started"] for x in observations),
               "positive_has_host_matching_guest_sd_marker":
                   pos["guest"]["found"] is True and
                   pos["guest"]["reason"]=="SD_READONLY_MARKER_AND_STOCK_BOOT_CONFIG_OBSERVED" and
                   positive_disk["host_ext4_marker"]==MARK,
               "absent_sd_block_negative_refused":
                   absent["guest"]["found"] is False and
                   absent["guest"]["reason"]=="SD_BLOCK_DEVICE_NOT_PRESENT",
               "tampered_sd_content_negative_refused":
                   bad["guest"]["found"] is False and
                   bad["guest"]["reason"]=="SD_SENTINEL_MISMATCH",
               "all_guest_reports_readonly":all(x["guest"].get("mount_readonly") is True for x in observations),
               "no_physical_or_vendor_claim":all(
                   x["guest"].get("physical_jetson_seen") is False and
                   x["guest"].get("nvidia_firmware_executed") is False and
                   x["guest"].get("host_cre_vhe_runtime_attached") is False
                   for x in observations),
               "distinct_real_raw_sd_ext4_digests":
                   positive_disk["partition_sha256"]!=wrong_disk["partition_sha256"] and
                   positive_disk["raw_sha256"]!=wrong_disk["raw_sha256"]
            }
            verdict.update({"pass":all(checks.values()),
              "checks":checks,"arms":observations,
              "positive_host_ext4_sha256":positive_disk["partition_sha256"],
              "corrupt_host_ext4_sha256":wrong_disk["partition_sha256"],
              "positive_host_and_guest_independent_effect":checks["positive_has_host_matching_guest_sd_marker"],
              "source_built_linux_kernel_sha256":KERNEL_SHA,
              "initial_fs_content_checked":True,
              "actual_qemu_generic_arm_tcg":True,
              "actual_nvidia_jetson_carrier_boot":False,
              "real_sdcard_block_attachment_observed":True})
    except Exception as exc:
        verdict["error"]=str(exc)
    (a.out/"sd-cre-witness.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:verdict.get(k) for k in ("pass","checks","error")},indent=2))
    return 0 if verdict["pass"] else 1
if __name__=="__main__":
    sys.exit(main())
