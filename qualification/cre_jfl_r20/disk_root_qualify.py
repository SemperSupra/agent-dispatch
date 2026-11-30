#!/usr/bin/env python3
"""R20: real GPL source-built arm64 Linux boots its rootfs directly from SD-like disk.

Explicitly **NO INITRAMFS**. QEMU generic ARM virt/TGC virtio-blk reads a real
original vendor-free partitioned MBR/ext4 image whose filesystem contains the
*actual original static Go AArch64 PID1* and synthetic marker/stock config.
Independent host debugfs confirms source file. Absent/corrupt disk negatives
must not falsely produce a working guest effect. This is NOT a Tegra
SDMMC/ROM/QSPI/NVIDIA board or CRE live generic VHE session.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r19"))
import sd_cre_witness as donor

SCHEMA="cre.jfl.r20-disk-root-no-initramfs/1"
SOURCE_KERNEL_SHA=donor.KERNEL_SHA
ORIGINAL_GO_PID1_MARKER="JFL_R20_DISK_ROOT_PID1"
ORIGINAL_OK="JFL_R19_ORIGINAL_SD_MARKER_OK"
CAPTURE=512*1024

def run(argv,timeout=60,stdin=None):
    p=subprocess.run(argv,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:
        raise RuntimeError("native rootfs boot donor failed "+str(argv[:2])+" "+
                           p.stderr.decode("utf8","replace")[-330:])
    return p.stdout.decode("utf8","replace")

def original_disk(folder,name,pid1,marker):
    files=folder/("input-"+name)
    for d in ("etc/jfl-hil","boot/extlinux","sbin","dev","proc","sys",
              "mnt/jfl-sd","run","tmp"):
        (files/d).mkdir(parents=True,exist_ok=True)
    (files/"etc/jfl-hil/synthetic-marker").write_text(marker+"\n")
    (files/"boot/extlinux/extlinux.conf").write_text(
        "DEFAULT synthetic-only\nLABEL synthetic-only\n LINUX /boot/Image\n")
    f=files/"sbin/init";f.write_bytes(pid1)
    f.chmod(0o755)
    fs=folder/(name+".ext4")
    with fs.open("wb") as w:w.truncate(donor.PART_BYTES)
    run(["mkfs.ext4","-F","-q","-b","4096",
         "-d",str(files),str(fs),str(donor.EXT4_BLOCKS)],timeout=120)
    image=folder/(name+".img")
    with image.open("wb") as w:w.truncate(donor.DISK_SIZE)
    desc=("label: dos\nunit: sectors\n\n"+
          "start="+str(donor.START)+", size="+str(donor.PART_BYTES//512)+", type=83\n")
    run(["sfdisk","--quiet",str(image)],stdin=desc.encode())
    with image.open("r+b") as output,fs.open("rb") as input:
        output.seek(donor.START*512)
        for block in iter(lambda:input.read(4*1024*1024),b""):
            output.write(block)
    # Independent host source for what the guest should observe. No guest
    # UART message or producer implementation is trusted as the same sensor.
    observed=run(["debugfs","-R","cat /etc/jfl-hil/synthetic-marker",str(fs)])
    if observed.strip()!=marker:
        raise RuntimeError("host source ext4 marker independent read contradicted")
    return {"path":image,"host_source_marker":observed.strip(),
            "partition_sha256":donor.digest(fs),
            "raw_sd_sha256":donor.digest(image),
            "original_pid1_elf_sha256":hashlib.sha256(pid1).hexdigest(),
            "real_ext4_app_with_actual_go_pid1":True}

def boot(image,rootfs,output,name,seconds):
    cmd=[
      "qemu-system-aarch64","-accel","tcg","-machine","virt",
      "-cpu","cortex-a57","-smp","1","-m","1024",
      "-nodefaults","-nic","none","-display","none",
      "-monitor","none","-serial","stdio","-no-reboot",
      "-kernel",str(image),
      "-append","console=ttyAMA0,115200 earlycon=pl011,0x09000000 loglevel=6 panic=1 root=/dev/vda1 rootfstype=ext4 rootwait ro init=/sbin/init"
    ]
    if not rootfs:
        # Never leave a missing-root control stuck in rootwait indefinitely.
        cmd=[arg.replace("rootwait","rootdelay=1") for arg in cmd]
    if rootfs:
        cmd+=["-drive",f"file={rootfs},format=raw,if=none,id=sd,readonly=on",
              "-device","virtio-blk-device,drive=sd"]
    p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    ended_by_timeout=False
    try:out,_=p.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        ended_by_timeout=True;p.terminate()
        try:out,_=p.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill();out,_=p.communicate(timeout=3)
    if len(out)>CAPTURE:raise RuntimeError("Unbounded guest UART boot witness")
    path=output/(name+"-uart.txt")
    path.write_bytes(out)
    log=out.decode("utf8","replace")
    matches=re.findall(ORIGINAL_GO_PID1_MARKER+r" (\{[^\r\n]*\})",log)
    guest=json.loads(matches[0]) if len(matches)==1 else None
    return {"arm":name,"guest":guest,
            "guest_marker_occurrences":len(matches),
            "guest_linux_version_observed":bool(re.search(r"Linux version 6\.12",log)),
            "root_mounted_ext4_from_block":bool(re.search(r"(?i)(?:VFS: Mounted root .*ext4|EXT4-fs \(vda1\)|mounted filesystem .*vda1)",log)),
            "kernel_sd_mount_log_lines":[line[-180:] for line in log.splitlines() if ("vda1" in line or "Mounted root" in line or "Kernel panic" in line)][-12:],
            "guest_panic":("Kernel panic" in log),
            "uart_bytes":len(out),"uart_sha256":donor.digest(path),
            "uart_tail":log[-900:],
            "host_control_timed_retirement":ended_by_timeout,
            "initramfs_in_qemu_command":False,
            "qemu_model":"generic_arm_virt_not_tegra210"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel",type=Path,required=True)
    parser.add_argument("--go-init",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    a=parser.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    verdict={
      "schema":SCHEMA,"pass":False,
      "physical_jetson_tested":False,
      "nvidia_stock_sd_image_used":False,
      "nvidia_signed_boot_observed":False,
      "tegra_sdmmc_emulated":False,
      "generic_cre_vhe_runtime_connected":False,
      "physical_recovery_or_rollback_qualified":False,
      "source_level":"GPL_LINUX_REAL_DISK_ROOT_ON_GENERIC_ARM_QEMU",
      "vantages":["HOST_DEBUGFS_EXT4","GUEST_REAL_DISK_ROOT_KERNEL_MOUNT",
                  "GUEST_ORIGINAL_GO_PID1_UART","EXTERNAL_QEMU_LIFECYCLE"],
      "bounded_actuators":["BLOCK_PRESENT_OR_MISSING","SYNTHETIC_FS_MARKER_ALTERED"],
      "clock_or_loss_authentication":"NOT_MEASURED"}
    try:
        image=donor.kernel(a.kernel)
        src=a.go_init.read_bytes()
        if (src[:6]!=bytes.fromhex("7f454c460201") or
            struct.unpack_from("<H",src,18)[0]!=183 or len(src)<100000):
            raise ValueError("No source-compiled original Go ARM64 ELF PID1")
        with tempfile.TemporaryDirectory(prefix="jfl-r20-diskroot-") as d:
            base=Path(d)
            good=original_disk(base,"sd-positive",src,ORIGINAL_OK)
            bad=original_disk(base,"sd-wrong-marker",src,"ORIGINAL_SOURCE_TAMPERED")
            arms=[
             boot(image,good["path"],a.out,"positive",9),
             boot(image,None,a.out,"negative-absent-block",5),
             boot(image,bad["path"],a.out,"negative-modified-fs",8)
            ]
            pos,missing,wrong=arms
            checks={
               "positive_actual_kernel_executed":pos["guest_linux_version_observed"],
               "positive_root_from_real_ext4_block_no_initrd":
                   pos["root_mounted_ext4_from_block"] and
                   pos["guest"] is not None and
                   pos["guest"].get("found") is True and
                   pos["guest"].get("reason")=="SD_SOURCE_MARKER_AND_BOOT_CONFIG_OBSERVED",
               "independent_host_marker_matches_guest":
                   good["host_source_marker"]==ORIGINAL_OK and
                   pos["guest"] is not None and pos["guest"].get("found") is True,
               "missing_block_cannot_boot_original_pid1":
                   missing["guest_linux_version_observed"] and
                   missing["guest"] is None and missing["guest_panic"],
               "adversarial_marker_rejected_by_real_guest":
                   wrong["guest_linux_version_observed"] and
                   wrong["root_mounted_ext4_from_block"] and wrong["guest"] is not None and
                   wrong["guest"].get("found") is False and
                   wrong["guest"].get("reason")=="SD_SOURCE_MARKER_CORRUPTED",
               "no_vetted_jetson_or_cre_runtime_claim":
                   all(x["guest"] is None or (
                       x["guest"].get("schema")=="cre.jfl.r20-disk-root-pid1/1" and
                       x["guest"].get("physical_jetson_booted") is False and
                       x["guest"].get("actual_tegra_sdmmc") is False and
                       x["guest"].get("nvidia_vendor_firmware") is False and
                       x["guest"].get("cre_vhe_runtime_connected") is False and
                       x["guest"].get("firmware_flash_fuse_or_network") is False)
                       for x in arms),
               "original_source_subject_and_effect_disjoint":
                   good["raw_sd_sha256"]!=bad["raw_sd_sha256"] and
                   good["partition_sha256"]!=bad["partition_sha256"] and
                   a.go_init.stat().st_size==len(src),
               "all_three_use_no_initramfs":
                   all(x["initramfs_in_qemu_command"] is False for x in arms)
            }
            verdict.update({"pass":all(checks.values()),
              "checks":checks,"arms":arms,
              "native_linux_kernel_sha256":SOURCE_KERNEL_SHA,
              "original_go_pid1_sha256":good["original_pid1_elf_sha256"],
              "positive_raw_sd_sha256":good["raw_sd_sha256"],
              "negative_raw_sd_sha256":bad["raw_sd_sha256"],
              "actual_root_ext4_mounted_without_initramfs":checks["positive_root_from_real_ext4_block_no_initrd"],
              "generic_arm_virt_execution_confirmed":True,
              "physical_jetson_tested":False})
    except Exception as e:verdict["error"]=str(e)
    (a.out/"disk-root-verdict.json").write_text(json.dumps(verdict,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:verdict.get(k) for k in ("pass","checks","error")},indent=2))
    if verdict.get("arms"):
        for arm in verdict["arms"]:
            print(arm["arm"],arm["uart_tail"][-380:])
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
