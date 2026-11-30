#!/usr/bin/env python3
"""R17 synthetic guestmount/libguestfs double; never a real NVIDIA stock image.

Exercises local owner-stock SD clone factory with real R15/R16 overlay code
and real ephemeral SSH host keys. The image backend is deliberately MOCKED:
does not prove libguestfs/Jetson SD boot or stock firmware compatibility.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import patch

ME=Path(__file__).with_name("stock_sd_factory.py")
SPEC=importlib.util.spec_from_file_location("jfl_r17",ME)
FACTORY=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FACTORY)
ROOT=ME.parent.parent
USER="hiltest"

def put(root,path,data):
 f=root/path;f.parent.mkdir(parents=True,exist_ok=True)
 f.write_bytes(data if isinstance(data,bytes) else data.encode())

def fixture(root):
 put(root,"etc/nv_tegra_release","# R32 (release), REVISION: 7.1; synthetic\n")
 put(root,"etc/os-release",'PRETTY_NAME="Ubuntu synthetic"\n')
 put(root,"etc/passwd",USER+":x:%d:%d::/home/%s:/bin/bash\n"%(os.geteuid(),os.getegid(),USER))
 put(root,"boot/extlinux/extlinux.conf","DEFAULT primary\nLABEL primary\n LINUX /boot/Image\n")
 put(root,"boot/Image",b"synthetic_original_stock_kernel_unchanged")
 put(root,"usr/bin/python3",b"synthetic-python")
 for dirname in ("etc/systemd/system","etc/ssh","home/"+USER):
  (root/dirname).mkdir(parents=True,exist_ok=True)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--arm64",type=Path,required=True)
 a=parser.parse_args()
 with tempfile.TemporaryDirectory() as td:
  base=Path(td)
  stock=base/"original-nano-stock-SYNTHETIC.img"
  with stock.open("wb") as f:
   f.truncate(FACTORY.MIN_IMAGE_BYTES)
  out=base/"owner-nano-HIL-SYNTHETIC.img"
  ownerkey=base/"owner.key"
  subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(ownerkey)],
                 check=True,capture_output=True,timeout=10)
  srcroot=base/"fixture-root"
  fixture(srcroot)
  private=base/"owner-private-enrollment"
  ns=argparse.Namespace(
   stock_image=stock,out_image=out,board="nano-b01",user=USER,
   owner_key=ownerkey.with_suffix(".key.pub"),
   beacon=a.arm64,collector=ROOT/"cre_jfl_r12/readonly_hil.py",
   controller_ip="192.168.56.21",controller_port=45881,
   private_host_dir=private,app_partition="/dev/sda1",
   apply=False,ack="",root_mount=None
  )
  dry=FACTORY.factory(ns)
  assert dry["pass"] and dry["mode"]=="DRY_RUN_NO_IO"
  assert not out.exists() and not private.exists()
  ns.apply=True
  try:
   FACTORY.factory(ns)
   raise AssertionError("owner approval without ACK accepted")
  except ValueError:
   pass
  assert not out.exists()
  ns.ack=FACTORY.ACK
  realrun=subprocess.run
  observed={"mounted":False,"wrote":False,"unmounted":False}
  def double(argv,**kwargs):
   if argv[0]=="guestmount":
    observed["mounted"]=True
    mount=Path(argv[-1])
    shutil.copytree(srcroot,mount,dirs_exist_ok=True)
    return subprocess.CompletedProcess(argv,0,b"",b"")
   if argv[0]=="guestunmount":
    observed["unmounted"]=True
    mount=Path(argv[-1])
    assert (mount/"etc/jfl-hil/enrollment.key").is_file()
    assert (mount/"etc/ssh/ssh_host_ed25519_key").is_file()
    assert (mount/"boot/Image").read_bytes()==b"synthetic_original_stock_kernel_unchanged"
    assert "LINUX" in (mount/"boot/extlinux/extlinux.conf").read_text()
    tmpfiles=list(out.parent.glob(".jfl-stock-sd-INCOMPLETE-*.img"))
    assert len(tmpfiles)==1
    with tmpfiles[0].open("r+b") as img:
     img.seek(2048)
     img.write(b"R17-SYNTHETIC-LIBGUESTFS-DOUBLE")
    observed["wrote"]=True
    shutil.rmtree(mount)
    return subprocess.CompletedProcess(argv,0,b"",b"")
   # Actually execute ephemeral test ssh-keygen, not remote shell.
   if argv[0]=="ssh-keygen":
    return realrun(argv,**kwargs)
   raise AssertionError("Unexpected external command "+str(argv))
  realwhich=shutil.which
  with patch.object(FACTORY.shutil,"which",side_effect=lambda c:("/usr/bin/"+c if c in
        ("guestmount","guestunmount") else realwhich(c))):
   with patch.object(FACTORY.subprocess,"run",side_effect=double):
    accepted=FACTORY.factory(ns)
  assert accepted["pass"] and accepted["mode"]=="LOCAL_STOCK_IMAGE_OVERLAY"
  assert all(observed.values())
  assert out.is_file() and out.stat().st_size==stock.stat().st_size
  assert out.stat().st_mode&0o777==0o600
  assert stock.read_bytes()[2048:2075]!=out.read_bytes()[2048:2075]
  assert private.is_dir() and (private/"hostkey-admission.json").exists()
  assert (private/"enrollment.key").stat().st_mode&0o777==0o600
  assert not accepted["image_physical_booted"]
  assert not accepted["signed_bootloadability_verified"]
  assert not accepted["recovery_or_rollback_verified"]
  print(json.dumps({
   "pass":True,"fidelity":"SYNTHETIC_STOCK_IMAGE_GUESTMOUNT_DOUBLE_ONLY",
   "dry_run_no_mutation":True,"owner_apply_ack_required":True,
   "separate_new_image_created":True,
   "original_stock_img_not_overwritten":True,
   "real_R15_rootfs_overlay_logic_exercised":True,
   "real_R16_unique_hostkey_pair_logic_exercised":True,
   "private_enrollment_key_protected":True,
   "mock_mount_and_unmount_observed":True,
   "vendor_firmware_acquired":False,
   "real_libguestfs_image_modified":False,
   "physical_jetson_booted":False
  },indent=2))
if __name__=="__main__":
 main()
