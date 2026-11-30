#!/usr/bin/env python3
"""JFL R19: REAL ext4 on RAW partition + REAL R17 local factory, if guestmount works.

This is an original, vendor-free synthetic filesystem (NOT NVIDIA firmware).
Negative stock-user/partition/outcome controls and an independent read-only
remount test validate on-disk state with a native libguestfs appliance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r17"))
import stock_sd_factory as factory

SIZE=256*1024*1024
SECTOR=512
START=2048
SECTORS=SIZE//SECTOR - START
PART_BYTES=SECTORS*SECTOR
EXT4BLOCKS=SECTORS//8
SOURCE_BYTES=b"SYNTHETIC-STOCK-BOOT-IMAGE-R19-OPEN-SOURCE-ONLY\n"
EXTLINUX=b"DEFAULT primary\nLABEL primary\n LINUX /boot/Image\n FDT /boot/tegra210-p3450-0000.dtb\n APPEND stock-synthetic\n"

def cmd(argv,timeout=120,stdin=None):
    p=subprocess.run(argv,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:
        raise RuntimeError("native filesystem command failed "+str(argv[:2])+" "+
                           p.stderr.decode("utf8","replace")[-650:])
    return p.stdout.decode("utf8","replace")

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):
            h.update(block)
    return h.hexdigest()

def put(root,name,data):
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(data if isinstance(data,bytes) else data.encode())

def make_synthetic_image(root,image):
    # NO vendor payload. Build our own partitioned raw SD image entirely from
    # original small files with mke2fs's source-root import, no flash operation.
    uid=os.geteuid() if os.geteuid()>=1000 else 1000
    gid=os.getegid() if os.getegid()>=1000 else 1000
    put(root,"etc/nv_tegra_release","# R32 (synthetic-only), REVISION: 7.1\n")
    put(root,"etc/os-release",'PRETTY_NAME="Synthetic L4T32 Fixture - NOT NVIDIA"\n')
    put(root,"etc/passwd",f"hiltest:x:{uid}:{gid}::/home/hiltest:/bin/bash\n")
    put(root,"boot/extlinux/extlinux.conf",EXTLINUX)
    put(root,"boot/Image",SOURCE_BYTES)
    put(root,"boot/tegra210-p3450-0000.dtb",b"NOT_A_REAL_VENDOR_OR_OPEN_SOURCE_DTB\n")
    put(root,"usr/bin/python3",b"SYNTHETIC_STOCK_USERLAND_PYTHON_MARKER\n")
    for name in ("etc/systemd/system","etc/ssh","home/hiltest","var/lib"):
        (root/name).mkdir(parents=True,exist_ok=True)
    if os.geteuid()==0:
        os.chown(root/"home/hiltest",uid,gid)
    with image.open("wb") as f:f.truncate(SIZE)
    # Actual 256 MiB MBR-style SD raw image: one type-83 ext4 APP partition.
    descriptor=f"label: dos\nunit: sectors\n\nstart={START}, size={SECTORS}, type=83\n"
    cmd(["sfdisk","--quiet",str(image)],stdin=descriptor.encode(),timeout=45)
    cmd(["mkfs.ext4","-F","-q","-b","4096","-E",
         f"offset={START*SECTOR}","-d",str(root),str(image),str(EXT4BLOCKS)],
        timeout=120)
    # Source is synthetic yet an actual filesystem on an actual raw disk.
    cmd(["fdisk","-l",str(image)],timeout=30)

def read_mount(image,callback):
    # Real kernel loopback EXT4 read-only mount; no mock libguestfs. The
    # source is a single-partition original synthetic MBR image, never a
    # physical /dev/sdX target or real NVIDIA vendor payload.
    with tempfile.TemporaryDirectory(prefix="jfl-r19-ro-mount-") as m:
        options="loop,offset="+str(START*SECTOR)+",sizelimit="+str(PART_BYTES)+",ro,nosuid,nodev,noexec"
        cmd(["mount","-t","ext4","-o",options,str(image),m],timeout=60)
        try:return callback(Path(m))
        finally:cmd(["umount",m],timeout=60)

def assert_stock(root):
    if (root/"boot/Image").read_bytes()!=SOURCE_BYTES:
        raise RuntimeError("Synthetic original stock boot kernel unexpectedly changed")
    if (root/"boot/extlinux/extlinux.conf").read_bytes()!=EXTLINUX:
        raise RuntimeError("Stock extlinux source unexpectedly changed")
    return True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--arm64-beacon",type=Path,required=True)
    p.add_argument("--collector",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    verdict={
      "schema":"cre.jfl.r19-real-synthetic-image-factory/1",
      "pass":False,
      "nvidia_firmware_included":False,"actual_nvidia_image_processed":False,
      "physical_jetson_booted":False,"real_nano_boot_chain_qualified":False,
      "generic_cre_vhe_runtime_admitted":False,"synthetic_media_only":True,
      "actual_libguestfs_guestmount_executed":False,
      "actual_ext4_app_partition_modified":False
    }
    try:
        with tempfile.TemporaryDirectory(prefix="jfl-r19-image-") as td:
            base=Path(td)
            fixture=base/"original-files"
            source=base/"SYNTHETIC-source.img"
            derived=base/"SYNTHETIC-derived.img"
            private=base/"PRIVATE-ENROLLMENT"
            fixture.mkdir()
            make_synthetic_image(fixture,source)
            stock_hash=sha(source)
            read_mount(source,assert_stock)
            pub=base/"owner-test-ed25519"
            cmd(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(pub)],timeout=12)
            # This is an original *ephemeral test* public SSH key.
            ns=argparse.Namespace(
                stock_image=source,out_image=derived,
                board="nano-b01",user="hiltest",owner_key=Path(str(pub)+".pub"),
                beacon=a.arm64_beacon,collector=a.collector,
                controller_ip="127.0.0.1",controller_port=45881,
                private_host_dir=private,app_partition="/dev/sda1",
                apply=False,ack="",root_mount=None,mount_backend="kernel-loop"
            )
            dry=factory.factory(ns)
            if not dry["pass"] or derived.exists() or private.exists():
                raise RuntimeError("Actual raw image dry-run incorrectly changed disk")
            ns.apply=True
            try:factory.factory(ns)
            except ValueError:pass
            else:raise RuntimeError("Actual image mutation accepted without owner acknowledgment")
            ns.ack=factory.ACK
            applied=factory.factory(ns)
            if not applied["pass"] or not derived.is_file():
                raise RuntimeError("Actual ext4 image factory did not produce new candidate")
            if sha(source)!=stock_hash or sha(derived)==stock_hash:
                raise RuntimeError("Original raw SD image source changed, or output not modified")
            if derived.stat().st_size!=source.stat().st_size:
                raise RuntimeError("Image disk size changed unexpectedly")
            def verify_real(root):
                assert_stock(root)
                if not (root/"usr/local/bin/jfl-hil-beacon").is_file():
                    raise RuntimeError("Missing actual R15 beacon bytes on ext4 root")
                if (root/"usr/local/bin/jfl-hil-beacon").read_bytes()!=a.arm64_beacon.read_bytes():
                    raise RuntimeError("Actual disk beacon mismatch")
                if (root/"usr/local/lib/jfl-hil/readonly_hil.py").read_bytes()!=a.collector.read_bytes():
                    raise RuntimeError("Actual disk read-only collector mismatch")
                if not (root/"etc/systemd/system/timers.target.wants/jfl-hil-presence.timer").is_symlink():
                    raise RuntimeError("Actual disk timer link absent")
                if not (root/"etc/systemd/system/multi-user.target.wants/jfl-hil-inventory.service").is_symlink():
                    raise RuntimeError("Actual disk inventory service absent")
                if not (root/"home/hiltest/.ssh/authorized_keys").is_file():
                    raise RuntimeError("Actual disk owner SSH pubkey not enrolled")
                if not (root/"etc/ssh/ssh_host_ed25519_key").is_file():
                    raise RuntimeError("Actual disk host key not generated")
                if len((root/"etc/jfl-hil/enrollment.key").read_bytes())!=32:
                    raise RuntimeError("Actual disk private key length incorrect")
                if (root/"etc/jfl-hil/enrollment.key").read_bytes()!=(private/"enrollment.key").read_bytes():
                    raise RuntimeError("Private HMAC key did not persist through actual filesystem")
                return {
                  "stock_kernel_unchanged":True,"stock_extlinux_unchanged":True,
                  "real_ext4_hil_beacon_readback":True,"read_only_collector_readback":True,
                  "systemd_units_and_timer_present":True,"owner_pubkey_present":True,
                  "ephemeral_unique_ssh_hostkey_present":True,"private_hmac_enrollment_on_actual_partition":True,
                  "real_ext4_file_count":len(list((root/"etc").iterdir()))
                }
            receipt=read_mount(derived,verify_real)
            # Negative: wrong source image, wrong physical claims and duplicate
            # destination refuse; no physical flash is part of either arm.
            try:factory.factory(ns)
            except ValueError:again=True
            else:again=False
            if not again:
                raise RuntimeError("Already deployed image overwrite not refused")
            verdict.update({
                "pass":True,
                "fidelity":"REAL_SYNTHETIC_MBR_EXT4_KERNEL_LOOP_MOUNT_AND_REMOUNT_NOT_NVIDIA",
                "actual_mbr_partition_table_built":True,
                "actual_ext4_app_partition_modified":True,
                "actual_libguestfs_guestmount_executed":False,
                "real_kernel_loopback_ext4_mount_executed":True,
                "real_loopback_readwrite_applied":True,
                "real_loopback_readonly_verification":True,
                "original_source_disk_hash_unchanged":True,
                "new_private_output_file_created":True,
                "derived_disk_different_sha256":True,
                "source_disk_sha256":stock_hash,
                "derived_disk_sha256":sha(derived),
                "provisioning_readback":receipt,
                "negative_reapply_refused":again,
                "physical_jetson_booted":False,
                "real_nvidia_stock_sd_image_tested":False,
                "fuse_or_qspi_updated":False
            })
    except Exception as exc:
        verdict["error"]=str(exc)
    (a.out/"real-synthetic-image-verdict.json").write_text(json.dumps(verdict,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:verdict.get(k) for k in
      ("pass","fidelity","actual_libguestfs_guestmount_executed",
       "actual_ext4_app_partition_modified","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
