#!/usr/bin/env python3
"""R17 LOCAL ONLY one-command *owner-supplied* Nano stock microSD image factory.

The source image is official NVIDIA stock media acquired privately by its
owner, never on public CI. Copies it to NEW output before modifying the APP
rootfs via libguestfs guestmount. Applies only R15 read-only HIL/SSH public-key
overlay and R16 unique pinned host-key enrollment. No bootloader/fuse flashing,
no root shell, no network scan or secret publication. Physical boot unqualified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"cre_jfl_r15"))
sys.path.insert(0,str(ROOT/"cre_jfl_r16"))
import provision_stock_root as provisioning
import pinned_ssh as pairing

ACK="I_AUTHORIZE_LOCAL_STOCK_SD_COPY_AND_HIL_OVERLAY"
SCHEMA="cre.jfl.owner-local-stock-sd-repackager/1"
MIN_IMAGE_BYTES=64*1024*1024

def loopback_partition_bounds(path):
    """Safety-limited kernel-loop backend: exactly one original MBR ext4 fixture.

    A real vendor Nano image may have many GPT partitions. Never guess APP
    offsets or silently treat this synthetic qualification backend as a
    general image flasher. The existing libguestfs path stays the default.
    """
    p=subprocess.run(["sfdisk","--json",str(path)],capture_output=True,text=True,timeout=20)
    if p.returncode:
        raise ValueError("cannot independently inspect raw image partition table")
    try:
        table=json.loads(p.stdout)["partitiontable"]
        parts=table["partitions"]
        sector=int(table.get("sectorsize",512))
        entry=parts[0]
        start=int(entry["start"])
        size=int(entry["size"])
    except (KeyError,ValueError,TypeError,IndexError,json.JSONDecodeError):
        raise ValueError("unrecognized real raw-disk partition geometry")
    if (table.get("label")!="dos" or len(parts)!=1 or
        str(entry.get("type","")).lower().removeprefix("0x")!="83" or
        sector!=512 or start<2048 or size<8192 or
        (start+size)*sector>path.stat().st_size):
        raise ValueError("kernel-loop only admits a single 512-byte-sector MBR Linux APP fixture")
    return start*sector,size*sector

def mount_owner_image(image,where,backend,app_partition):
    if backend=="guestmount":
        subprocess.run(["guestmount","-a",str(image),"-m",app_partition,"--rw",str(where)],
                       capture_output=True,check=True,timeout=90)
        return
    if backend not in ("kernel-loop","kernel-loop-nano-gpt"):
        raise ValueError("unknown explicit local disk mounting backend")
    if os.geteuid()!=0 or app_partition!="/dev/sda1":
        raise ValueError("kernel loopback backend requires local root and inspected first APP")
    if backend=="kernel-loop-nano-gpt":
        sys.path.insert(0,str(ROOT/"cre_jfl_r20"))
        from nano_gpt_app import app_geometry
        geo=app_geometry(image)
        offset,length=geo["start_bytes"],geo["length_bytes"]
    else:
        offset,length=loopback_partition_bounds(image)
    # Only an original local raw image regular FILE; the approved MBR
    # partition table controls bounds. Never accept /dev/sdX.
    options="loop,offset="+str(offset)+",sizelimit="+str(length)+",rw,nosuid,nodev,noexec"
    subprocess.run(["mount","-t","ext4","-o",options,str(image),str(where)],
                   capture_output=True,check=True,timeout=90)
    if not os.path.ismount(where):
        raise ValueError("real isolated loopback partition not mounted")

def unmount_owner_image(where,backend):
    if backend=="guestmount":
        subprocess.run(["guestunmount",str(where)],
                       capture_output=True,check=True,timeout=90)
    elif backend in ("kernel-loop","kernel-loop-nano-gpt"):
        subprocess.run(["umount",str(where)],
                       capture_output=True,check=True,timeout=90)
    else:
        raise ValueError("unknown explicit mounting backend")

def sha(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for b in iter(lambda:f.read(4*1024*1024),b""):h.update(b)
 return h.hexdigest()

def checks(a):
 original=a.stock_image.resolve()
 target=a.out_image.resolve()
 if (not original.is_file() or a.stock_image.is_symlink() or
     original.suffix!=".img" or original.stat().st_size<MIN_IMAGE_BYTES):
  raise ValueError("owner stock source must be existing uncompressed Nano raw .img")
 if target==original or target==Path("/") or a.out_image.exists() or a.out_image.is_symlink():
  raise ValueError("output must be separate new path (never replace stock image or device)")
 if not target.parent.is_dir():
  raise ValueError("output parent directory must already exist")
 if a.app_partition!="/dev/sda1":
  raise ValueError("unverified stock APP partition selection; only inspected /dev/sda1 candidate permitted")
 if not a.collector.is_file() or not a.beacon.is_file() or not a.owner_key.is_file():
  raise ValueError("missing exact local open source HIL binary/collector or owner public SSH key")
 if a.private_host_dir.exists() or a.private_host_dir.is_symlink():
  raise ValueError("local controller private enrollment directory must not exist")
 if a.root_mount is not None:
  raise ValueError("raw block device/mountpoint manipulation is not caller-selectable")
 if (not re.fullmatch(r"nano-a0[2]|nano-b01",a.board) or
     not provisioning.USER.fullmatch(a.user)):
  raise ValueError("invalid owner Nano board/user selection")
 # The generated image and client enrollment directory contain secret keys.
 # They are owner-local private files, never GitHub artifacts or library assets.
 return original,target

def factory(a):
 original,target=checks(a)
 result={"schema":SCHEMA,"pass":False,
   "mode":"DRY_RUN_NO_IO" if not a.apply else "LOCAL_STOCK_IMAGE_OVERLAY",
   "source_image_bytes":original.stat().st_size,
   "board_profile_requested":a.board,
   "physical_carrier_verified":False,
   "nvidia_stock_image_redistributed":False,
   "image_physical_booted":False,
   "recovery_or_rollback_verified":False,
   "signed_bootloadability_verified":False,
   "output_contains_per_device_private_material":a.apply,
   "stock_source_overwritten":False,
   "partition_or_fuse_programmed":False,
   "network_dhcp_server_changed":False,
   "remote_ssh_commands_executed":False,
   "source_license_admission":"OWNER_LOCAL_ONLY",
   "factory_qualified_on_real_stock_image":False}
 if not a.apply:
  result["pass"]=True
  result["next_gate"]="Owner stock image, existing OEM user, suitable APP partition and local libguestfs"
  return result
 if a.ack!=ACK:
  raise ValueError("apply requires explicit local stock SD copy/overlay acknowledgement")
 backend=getattr(a,"mount_backend","guestmount")
 if backend not in ("guestmount","kernel-loop","kernel-loop-nano-gpt"):
  raise ValueError("unknown explicit local disk mounting backend")
 utilities=("guestmount","guestunmount") if backend=="guestmount" else ("mount","umount","sfdisk")
 for util in utilities:
  if shutil.which(util) is None:
   raise ValueError("explicit local disk backend missing tool "+util)
 if backend in ("kernel-loop","kernel-loop-nano-gpt") and os.geteuid()!=0:
  raise ValueError("kernel-loop native ext4 mount requires local root; no image copied")
 gpt_geom=None
 original_protected=None
 if backend=="kernel-loop-nano-gpt":
  sys.path.insert(0,str(ROOT/"cre_jfl_r20"))
  from nano_gpt_app import app_geometry,protected_regions_hash
  gpt_geom=app_geometry(original)
  original_protected=protected_regions_hash(original,gpt_geom)
 # Keep result filename absent until every overlay/key and unmount has succeeded.
 # This intentionally operates on a NEW copy, never on /dev/sdX or the original.
 fd,tmp=tempfile.mkstemp(prefix=".jfl-stock-sd-INCOMPLETE-",suffix=".img",dir=target.parent)
 os.close(fd)
 tmp=Path(tmp)
 os.chmod(tmp,0o600)
 mount_dir=Path(tempfile.mkdtemp(prefix="jfl-owner-stock-app-"))
 mounted=False
 try:
  shutil.copyfile(original,tmp)
  if tmp.stat().st_size!=original.stat().st_size:
   raise ValueError("stock raw image copy size mismatch")
  # libguestfs hosts a disposable guest block model. No user-provided shell,
  # commands, partition offsets, public URI or privileged real block device.
  mount_owner_image(tmp,mount_dir,backend,a.app_partition)
  mounted=True
  opts=argparse.Namespace(root=mount_dir,user=a.user,board=a.board,
      owner_key=a.owner_key,beacon=a.beacon,collector=a.collector,
      controller_ip=a.controller_ip,controller_port=a.controller_port,
      private_host_dir=a.private_host_dir,apply=True,ack=provisioning.ACK)
  applied=provisioning.provision(opts)
  if applied.get("operation")!="LOCAL_OWNER_STOCK_ROOT_OVERLAY_APPLIED":
   raise ValueError("R15 owner rootfs enrollment not accepted")
  pinned=pairing.pair(mount_dir,a.private_host_dir,True,pairing.ACK)
  if pinned.get("mode")!="LOCAL_OWNER_PINNED_HOSTKEY":
   raise ValueError("R16 per-device host identity not admitted")
  # Prevent accidental stock kernel, extlinux or boot partitions changes by
  # these entrypoints; actual source validation happens inside R15 preflight.
  unmount_owner_image(mount_dir,backend)
  mounted=False
  if tmp.stat().st_size!=original.stat().st_size:
   raise ValueError("derived stock image changed block size")
  if gpt_geom is not None:
   from nano_gpt_app import app_geometry,protected_regions_hash
   new_geom=app_geometry(tmp)
   if (new_geom["start_bytes"]!=gpt_geom["start_bytes"] or
       new_geom["length_bytes"]!=gpt_geom["length_bytes"] or
       protected_regions_hash(tmp,gpt_geom)!=original_protected):
    raise ValueError("FAIL CLOSED: GPT, boot stages, or non-APP bytes changed")
  before=sha(original)
  after=sha(tmp)
  if before==after:
   raise ValueError("stock image remained identical after rootfs enrollment")
  os.replace(tmp,target)
  os.chmod(target,0o600)
  result.update({"pass":True,
    "status":"LOCAL_NEW_STOCK_IMAGE_WITH_UNQUALIFIED_HIL_OVERLAY",
    "gpt_boot_and_nonapp_preserved":gpt_geom is not None,
    "gpt_app_source_geometry":gpt_geom,
    "nonapp_protected_sha256":original_protected,
    "source_image_sha256":before,
    "derived_image_sha256":after,
    "derived_image_bytes":target.stat().st_size,
    "private_controller_enrollment_created":True,
    "private_hostkey_pin_created":True,
    "read_only_inventory_at_boot_installed":True,
    "one_way_authenticated_presence_installed":True,
    "operator_ssh_public_key_enrolled":True,
    "sshd_service_enabled_by_factory":False,
    "image_physical_booted":False,
    "final_image_ready_for_stock_BOOT_ROM":"UNKNOWN_REQUIRES_PHYSICAL_QSPI_COMPAT",
    "next_gate":"Spare SD boot under UART observation, stock QSPI compatibility, known host SSH and separate rollback proof"})
  return result
 finally:
  if mounted:
   try:unmount_owner_image(mount_dir,backend)
   except (subprocess.CalledProcessError,subprocess.TimeoutExpired,ValueError):
    print("JFL_PRIVATE_MOUNT_STILL_ACTIVE_REQUIRES_OWNER_REVIEW",file=sys.stderr)
  if mount_dir.exists():
   try:mount_dir.rmdir()
   except OSError:pass
  # Preserve incomplete private candidate for explicit owner review; never
  # delete a non-owned image or suggest it is safe to flash.
  if not result.get("pass") and tmp.exists():
   print("JFL_PRIVATE_INCOMPLETE_STOCK_IMAGE_REQUIRES_OWNER_REVIEW",file=sys.stderr)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--stock-image",type=Path,required=True)
 p.add_argument("--out-image",type=Path,required=True)
 p.add_argument("--board",choices=("nano-a02","nano-b01"),required=True)
 p.add_argument("--user",required=True)
 p.add_argument("--owner-key",type=Path,required=True)
 p.add_argument("--beacon",type=Path,required=True)
 p.add_argument("--collector",type=Path,required=True)
 p.add_argument("--controller-ip",required=True)
 p.add_argument("--controller-port",type=int,default=45881)
 p.add_argument("--private-host-dir",type=Path,required=True)
 p.add_argument("--app-partition",default="/dev/sda1")
 p.add_argument("--mount-backend",choices=("guestmount","kernel-loop","kernel-loop-nano-gpt"),default="guestmount",
                help="Default libguestfs; explicit kernel-loop-nano-gpt requires local root, validated APP #1 and immutable non-APP bytes")
 p.add_argument("--apply",action="store_true")
 p.add_argument("--ack",default="")
 # no actual caller-provided mountpoint accepted
 a=p.parse_args();a.root_mount=None
 try:
  result=factory(a)
  print(json.dumps(result,indent=2,sort_keys=True))
  return 0 if result["pass"] else 1
 except (ValueError,OSError,subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
  print("JFL_STOCK_SD_FACTORY_REFUSED: "+str(exc)[:240],file=sys.stderr)
  return 2
if __name__=="__main__":sys.exit(main())
