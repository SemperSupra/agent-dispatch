#!/usr/bin/env python3
"""Native GPT multi-partition vendor-FREE Nano APP source provisioning RDTE.

Creates a real, original 256MiB GPT with APP p1 and several source-known
boot-stage partitions, plus a real ext4 APP. Uses Linux kernel-loopback RW
and RO mounts and existing R15/R16 source via R17 *on file copies only*.
No original NVIDIA firmware, owner SD or bootloader bytes are acquired.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

SRC=Path(__file__).resolve().parent
sys.path.insert(0,str(SRC))
sys.path.insert(0,str(SRC.parent/"cre_jfl_r17"))
import nano_gpt_app
import stock_sd_factory as factory

SIZE=256*1024*1024
SECTOR=512
APP_START=32768
APP_COUNT=262144
APP_TYPE=nano_gpt_app.APP_TYPE
BOOT={"TBC":(2048,128),"LNX":(4096,256),"DTB":(6144,512)}
MARK=b"ORIGINAL_SYNTHETIC_GPT_NANO_STOCK_KERNEL_NOT_VENDOR\n"
BOOTCONF=b"DEFAULT primary\nLABEL primary\n LINUX /boot/Image\n APPEND SYNTHETIC-R20\n"

def cmd(argv,stdin=None,timeout=60):
    r=subprocess.run(argv,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if r.returncode:
        raise RuntimeError("Native GPT/ext4 operation failed "+repr(argv[:2])+" "+
                           r.stderr.decode("utf8","replace")[-450:])
    return r.stdout.decode("utf8","replace")

def put(root,name,blob):
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(blob if isinstance(blob,bytes) else blob.encode())

def source_root(root):
    root.mkdir()
    put(root,"etc/nv_tegra_release","# R32 (synthetic open source), REVISION: 7.1\n")
    put(root,"etc/os-release",'PRETTY_NAME="JFL R20 vendor-free synthetic Nano GPT"\n')
    put(root,"etc/passwd","hiltest:x:1000:1000::/home/hiltest:/bin/bash\n")
    put(root,"boot/extlinux/extlinux.conf",BOOTCONF)
    put(root,"boot/Image",MARK)
    put(root,"usr/bin/python3",b"ONLY A SYNTHETIC PYTHON TEST FILE\n")
    for d in ("etc/systemd/system","etc/ssh","home/hiltest","var/lib"):
        (root/d).mkdir(parents=True,exist_ok=True)
    if os.geteuid()==0:
        os.chown(root/"home/hiltest",1000,1000)

def partition_lines(app_first=True, duplicate=False):
    a=f"start={APP_START}, size={APP_COUNT}, type={APP_TYPE}, name=APP"
    boot=[f"start={offset}, size={size}, type={APP_TYPE}, name={name}"
          for name,(offset,size) in BOOT.items()]
    if duplicate:
        boot[0]=boot[0].replace("name=TBC","name=APP")
    return [a,*boot] if app_first else [boot[0],a,*boot[1:]]

def create(root,image,app_first=True,duplicate=False):
    source_root(root)
    with image.open("wb") as f:f.truncate(SIZE)
    table="label: gpt\nunit: sectors\n\n"+"\n".join(
        partition_lines(app_first,duplicate))+"\n"
    cmd(["sfdisk","--quiet",str(image)],stdin=table.encode())
    # E2FS puts the real superblock at APP offset+1024; this is a genuine
    # filesystem and does not include NVIDIA stock binary payloads.
    cmd(["mkfs.ext4","-F","-q","-b","4096",
         "-E",f"offset={APP_START*SECTOR}","-d",str(root),
         str(image),str(APP_COUNT//8)],timeout=120)
    with image.open("r+b") as f:
        for name,(start,_) in BOOT.items():
            f.seek(start*SECTOR)
            f.write(("ORIGINAL_SYNTHETIC_BOOTSTAGE_"+name).encode())
    return image

def read_mount(image,callback):
    geo=nano_gpt_app.app_geometry(image)
    offset=geo["start_bytes"];length=geo["length_bytes"]
    with tempfile.TemporaryDirectory(prefix="jfl-r20-gpt-ro-") as d:
        options=f"loop,offset={offset},sizelimit={length},ro,nosuid,nodev,noexec"
        cmd(["mount","-t","ext4","-o",options,str(image),d])
        try:return callback(Path(d))
        finally:cmd(["umount",d])

def assert_stock(root):
    if (root/"boot/Image").read_bytes()!=MARK:
        raise RuntimeError("GPT candidate changed stock Image")
    if (root/"boot/extlinux/extlinux.conf").read_bytes()!=BOOTCONF:
        raise RuntimeError("GPT candidate changed stock boot config")
    return True

def refusal(f):
    try:f()
    except (ValueError,RuntimeError):return True
    return False

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--arm64",type=Path,required=True)
    p.add_argument("--collector",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    receipt={"schema":"cre.jfl.nano-gpt-app-physical-source-readiness/1",
      "pass":False,
      "physical_nano_tested":False,"nvidia_stock_sd_img_acquired":False,
      "real_nano_gpt_vendor_bytes_processed":False,"physical_boot_verified":False,
      "actual_qspi_or_fuses_observed":False,"cre_live_vhe_session_attached":False,
      "scope":"ORIGINAL_SYNTHETIC_MULTIPARTITION_GPT_EXT4_ONLY"}
    try:
        if os.geteuid()!=0:raise ValueError("Native kernel-loop GPT fixture requires root in isolated runner")
        with tempfile.TemporaryDirectory(prefix="jfl-r20-gpt-") as d:
            base=Path(d)
            root=base/"root"
            raw=create(root,base/"synthetic-stock.img")
            geometry=nano_gpt_app.app_geometry(raw)
            if (geometry["partition_number"]!=1 or geometry["partition_count"]!=4 or
                set(geometry["boot_labels"])!=set(BOOT)):
                raise RuntimeError("Exact source GPT Nano APP donor layout not observed")
            original_sha=factory.sha(raw)
            protected=nano_gpt_app.protected_regions_hash(raw,geometry)
            read_mount(raw,assert_stock)
            owner=base/"owner-ephemeral"
            cmd(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(owner)])
            out=base/"stock-image-private-HIL.img"
            priv=base/"owner-private-controller"
            ns=argparse.Namespace(
              stock_image=raw,out_image=out,board="nano-b01",user="hiltest",
              owner_key=Path(str(owner)+".pub"),beacon=a.arm64,
              collector=a.collector,controller_ip="127.0.0.1",
              controller_port=45881,private_host_dir=priv,
              app_partition="/dev/sda1",root_mount=None,
              mount_backend="kernel-loop-nano-gpt",
              apply=False,ack="")
            plan=factory.factory(ns)
            if not plan["pass"] or out.exists() or priv.exists():
                raise RuntimeError("Dry-run unexpectedly wrote GPT stock")
            ns.apply=True
            if not refusal(lambda:factory.factory(ns)):
                raise RuntimeError("Missing owner consent did not refuse")
            ns.ack=factory.ACK
            applied=factory.factory(ns)
            if (not applied["pass"] or
                applied.get("gpt_boot_and_nonapp_preserved") is not True):
                raise RuntimeError("Actual raw GPT factory did not attest outside-APP preservation")
            if factory.sha(raw)!=original_sha or factory.sha(out)==original_sha:
                raise RuntimeError("Original source overwritten or no new GPT output")
            if nano_gpt_app.protected_regions_hash(out,geometry)!=protected:
                raise RuntimeError("GPT firmware/other bytes changed")
            if not refusal(lambda:factory.factory(ns)):
                raise RuntimeError("Refuse to replace previously provisioned image")
            def verify(rootfs):
                assert_stock(rootfs)
                required=("etc/jfl-hil/enrollment.key",
                          "usr/local/bin/jfl-hil-beacon",
                          "usr/local/lib/jfl-hil/readonly_hil.py",
                          "etc/ssh/ssh_host_ed25519_key",
                          "home/hiltest/.ssh/authorized_keys",
                          "etc/systemd/system/timers.target.wants/jfl-hil-presence.timer")
                if any(not (rootfs/f).exists() for f in required):
                    raise RuntimeError("Actual GPT APP missing installed read-only HIL")
                if (rootfs/"etc/jfl-hil/enrollment.key").read_bytes()!=(
                    priv/"enrollment.key").read_bytes():
                    raise RuntimeError("Private HMAC enrollment mismatch")
                if (rootfs/"usr/local/bin/jfl-hil-beacon").read_bytes()!=a.arm64.read_bytes():
                    raise RuntimeError("Actual copied ARM64 sensor changed")
                return {"stock_kernel_extlinux_unchanged":True,
                        "actual_ext4_hil_files_remounted_read_only":True,
                        "installed_per_card_local_hmac_secret_consistent":True,
                        "original_go_arm64_hil_beacon_on_ext4":True}
            positive=read_mount(out,verify)
            # Real negative GPT images are created separately; protect both
            # the physical-order APP #1 and semantic APP label uniqueness.
            wrong_root=base/"wrong-source"
            wrong=create(wrong_root,base/"wrong-order.img",app_first=False)
            dup_root=base/"dup-source"
            dup=create(dup_root,base/"duplicate-app.img",duplicate=True)
            controls={
              "non_first_app_rejected":refusal(lambda:nano_gpt_app.app_geometry(wrong)),
              "duplicate_app_rejected":refusal(lambda:nano_gpt_app.app_geometry(dup)),
              "owner_ack_required":True,
              "reapply_and_image_overwrite_rejected":True,
              "original_raw_image_unchanged":factory.sha(raw)==original_sha
            }
            # A deliberately changed boot-stage byte must be detected even
            # when its APP filesystem remains valid.
            tampered=base/"boot-canary-tampered.img"
            shutil.copyfile(out,tampered)
            with tampered.open("r+b") as f:
                f.seek(BOOT["TBC"][0]*SECTOR)
                f.write(b"BAD_BOOT_STAGE")
            controls["outside_app_boot_tamper_detected"]=(
                nano_gpt_app.protected_regions_hash(tampered,geometry)!=protected)
            # Independent JSON table mutation: overlap must be refused even
            # if its underlying ext4 APP bytes remain otherwise unchanged.
            p=subprocess.run(["sfdisk","--json",str(raw)],
                             text=True,capture_output=True,check=True)
            forged=json.loads(p.stdout)
            forged["partitiontable"]["partitions"][1]["start"]=APP_START
            with patch.object(nano_gpt_app.subprocess,"run",
                              return_value=subprocess.CompletedProcess(
                                  ["sfdisk"],0,json.dumps(forged),"")):
                controls["overlapping_gpt_geometry_rejected"]=refusal(
                    lambda:nano_gpt_app.app_geometry(raw))
            if not all(controls.values()):
                raise RuntimeError("GPT positive/negative controls refused "+repr(controls))
            receipt.update({
               "pass":True,"actual_linux_loop_rw_and_independent_ro":True,
               "actual_source_gpt_partition_count":4,
               "actual_gpt_geometry":geometry,
               "original_source_sha256":original_sha,
               "outside_app_sha256":protected,
               "outside_app_exact_bytes_preserved":True,
               "new_private_output_only":True,
               "positive_readback":positive,
               "negative_controls":controls,
               "physical_jetson_tested":False,
               "real_nvidia_stock_sd_img_acquired":False
            })
    except Exception as exc:
        receipt["error"]=str(exc)
    (a.out/"gpt-app-evidence.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:receipt.get(k) for k in ("pass","actual_source_gpt_partition_count",
              "outside_app_exact_bytes_preserved","negative_controls","error")},indent=2))
    return 0 if receipt["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
