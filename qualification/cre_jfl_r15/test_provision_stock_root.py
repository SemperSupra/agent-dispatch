#!/usr/bin/env python3
"""Free public-runner synthetic Nano rootfs and LAN bootstrap negative tests.

No NVIDIA proprietary image, actual hardware, serial/keys, credentials or
owner's network is used. Ephemeral test SSH keys are discarded at job end.
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile

SOURCE=pathlib.Path(__file__).with_name("provision_stock_root.py")
COLLECTOR=pathlib.Path(__file__).parent.parent/"cre_jfl_r12/readonly_hil.py"
USER="hiltest"

def put(root,rel,contents):
 p=root/rel;p.parent.mkdir(parents=True,exist_ok=True)
 if isinstance(contents,str):contents=contents.encode()
 p.write_bytes(contents)

def fixture(root):
 put(root,"etc/nv_tegra_release","# R32 (release), REVISION: 7.1\n")
 put(root,"etc/os-release",'PRETTY_NAME="Ubuntu 18.04 (synthetic fixture)"\n')
 put(root,"boot/extlinux/extlinux.conf","DEFAULT primary\nLABEL primary\n LINUX /boot/Image\n")
 put(root,"etc/passwd",USER+":x:%d:%d::/home/%s:/bin/bash\n"%(os.geteuid(),os.getegid(),USER))
 put(root,"usr/bin/python3",b"synthetic fixture python marker")
 put(root,"boot/Image",b"original synthetic untouched stock kernel")
 (root/"etc/systemd/system").mkdir(parents=True,exist_ok=True)
 (root/"home"/USER).mkdir(parents=True,exist_ok=True)

def cmd(args):
 return subprocess.run([sys.executable,str(SOURCE),*args],
           stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=12)

def main():
 if len(sys.argv)!=2:
  raise ValueError("expected source-built public AArch64 beacon path")
 beacon=pathlib.Path(sys.argv[1])
 assert beacon.is_file(), "arm64 beacon missing"
 with tempfile.TemporaryDirectory() as d:
  base=pathlib.Path(d)
  root=base/"stock-nano-fixture"
  fixture(root)
  priv=base/"private-controller"
  pub=base/"owner-ssh"
  result=subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(pub)],
           stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=10)
  if result.returncode:
   raise RuntimeError("Local ephemeral SSH test key generation unavailable")
  values=[
   "--root",str(root),"--board","nano-b01","--user",USER,
   "--owner-key",str(pub)+".pub","--beacon",str(beacon),
   "--collector",str(COLLECTOR),
   "--controller-ip","192.168.56.21","--controller-port","45881",
   "--private-host-dir",str(priv)
  ]
  before=(root/"boot/extlinux/extlinux.conf").read_bytes()
  dry=cmd(values)
  assert dry.returncode==0,dry.stderr
  assert json.loads(dry.stdout)["operation"]=="DRY_RUN_PLAN"
  assert not priv.exists()
  assert not (root/"etc/jfl-hil").exists()
  refused=cmd(values+["--apply"])
  assert refused.returncode==2
  assert not priv.exists()
  invalid=values[:]
  n=invalid.index("192.168.56.21")
  invalid[n]="8.8.8.8"
  denied=cmd(invalid+["--apply","--ack","I_AUTHORIZE_READONLY_HIL_ENROLLMENT"])
  assert denied.returncode==2
  assert not priv.exists()
  good=cmd(values+["--apply","--ack","I_AUTHORIZE_READONLY_HIL_ENROLLMENT"])
  assert good.returncode==0,good.stderr
  outcome=json.loads(good.stdout)
  assert outcome["operation"]=="LOCAL_OWNER_STOCK_ROOT_OVERLAY_APPLIED"
  assert outcome["physical_hardware_booted"] is False
  assert outcome["stock_kernel_or_dtb_replaced"] is False
  assert outcome["firmware_flash_or_fuse_programming"] is False
  assert outcome["stock_extlinux_left_unchanged"] is True
  assert (root/"boot/extlinux/extlinux.conf").read_bytes()==before
  assert (root/"boot/Image").read_bytes()==b"original synthetic untouched stock kernel"
  descriptor=json.loads((priv/"enrollment.json").read_text())
  assert descriptor["ssh_host_key_verified"] is False
  assert descriptor["remote_execution_enabled"] is False
  secret=(priv/"enrollment.key").read_bytes()
  assert len(secret)==32
  assert (root/"etc/jfl-hil/enrollment.key").read_bytes()==secret
  assert secret.hex() not in good.stdout
  assert secret.hex() not in (priv/"enrollment.json").read_text()
  for name in (priv/"enrollment.key",root/"etc/jfl-hil/enrollment.key",
               root/"home"/USER/".ssh/authorized_keys"):
   assert (name.stat().st_mode&0o777)==0o600,(name,name.stat().st_mode&0o777)
  assert (root/"var/lib/jfl-hil").is_dir()
  assert (root/"var/lib/jfl-hil").stat().st_mode&0o777==0o700
  assert (root/"etc/systemd/system/multi-user.target.wants/jfl-hil-inventory.service").is_symlink()
  assert (root/"etc/systemd/system/timers.target.wants/jfl-hil-presence.timer").is_symlink()
  assert (root/"usr/local/bin/jfl-hil-beacon").read_bytes()==beacon.read_bytes()
  assert (root/"usr/local/lib/jfl-hil/readonly_hil.py").read_bytes()==COLLECTOR.read_bytes()
  assert "ssh-ed25519" in (root/"home"/USER/".ssh/authorized_keys").read_text()
  reapply=cmd(values+["--apply","--ack","I_AUTHORIZE_READONLY_HIL_ENROLLMENT"])
  assert reapply.returncode==2
  assert (priv/"enrollment.key").read_bytes()==secret
  wrong_root=list(values)
  wrong_root[1]=str(base/"nonexistent")
  nonexistent=cmd(wrong_root)
  assert nonexistent.returncode==2 and "not an inspected" in nonexistent.stderr or (nonexistent.returncode==2 and "no host root" in nonexistent.stderr)
  print(json.dumps({
    "pass":True,"test":"synthetic-stock-nano-rootfs-only",
    "private_key_mode":True,"private_receipts":True,
    "no_flash_or_stock_image_modification":True,
    "dry_run":True,"explicit_apply_required":True,
    "second_enrollment_refused":True,
    "public_controller_refused":True,
    "local_ssh_public_key_enrollment":True,
    "physical_jetson_tested":False,"real_HIL_controller_executed":False
  },indent=2))
if __name__=="__main__":
 main()
