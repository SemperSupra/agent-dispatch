#!/usr/bin/env python3
"""R16 synthetic only: real ephemeral host-key pin + mocked SSH contract.

No network SSH endpoint, actual Jetson, vendor firmware or private source.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

SRC=Path(__file__).with_name("pinned_ssh.py")
spec=importlib.util.spec_from_file_location("jfl_pinned_ssh",SRC)
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

def write_private(path,blob):
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_bytes(blob if isinstance(blob,bytes) else blob.encode())
 path.chmod(0o600)

def fails(call):
 try:call()
 except (ValueError,OSError):return True
 return False

def main():
 with tempfile.TemporaryDirectory() as td:
  base=Path(td)
  root=base/"synthetic-stock"
  host=root/"etc/ssh"
  host.mkdir(parents=True)
  (root/"etc/nv_tegra_release").write_text("# R32 synthetic fixture\n")
  folder=base/"controller-private"
  folder.mkdir(mode=0o700)
  did="jfl-nano-1234567890abcdef01234567"
  write_private(folder/"enrollment.key",bytes(range(32)))
  write_private(folder/"enrollment.json",json.dumps({
   "device_id":did,"ssh_host_key_verified":False,"remote_execution_enabled":False
  }))
  dry=mod.pair(root,folder,False,"")
  assert dry["mode"]=="DRY_RUN_ONLY" and not (folder/"known_hosts").exists()
  assert fails(lambda:mod.pair(root,folder,True,""))
  accepted=mod.pair(root,folder,True,mod.ACK)
  assert accepted["pass"] and accepted["mode"]=="LOCAL_OWNER_PINNED_HOSTKEY"
  hostprivate=host/"ssh_host_ed25519_key"
  assert hostprivate.is_file() and stat.S_IMODE(hostprivate.stat().st_mode)==0o600
  known=folder/"known_hosts"
  assert known.stat().st_mode&0o777==0o600
  assert known.read_text().startswith(did+" ssh-ed25519 ")
  assert mod.fingerprint(mod.hostpub((hostprivate.with_suffix(".pub")).read_bytes()))==accepted["host_key_sha256"]
  assert fails(lambda:mod.pair(root,folder,True,mod.ACK))
  presence=base/"private-presence.json"
  write_private(presence,json.dumps({
   "schema":"cre.jfl.local-hil-presence/1","pass":True,
   "status":"ENROLLED_LOCAL_DEVICE_SEEN_READONLY",
   "device_id":did,"source_ip":"127.0.0.1",
   "device_commands_executed":False
  }))
  idkey=base/"owner-private-ed25519"
  # This is an ephemeral local test identity; no real or shipped private keys.
  subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(idkey)],
                 check=True,capture_output=True,timeout=10)
  target=base/"private-HIL-observation.json"
  plan=mod.observe(folder,presence,"hiltest",idkey,target,False)
  assert plan["ssh_attempted"] is False
  assert not target.exists()
  assert fails(lambda:mod.observe(folder,presence,"root",idkey,target,True))
  bad=json.loads(presence.read_text())
  bad["device_id"]="jfl-nano-ffffffffffffffffffffffff"
  write_private(presence,json.dumps(bad))
  assert fails(lambda:mod.observe(folder,presence,"hiltest",idkey,target,True))
  bad["device_id"]=did;bad["source_ip"]="8.8.8.8"
  write_private(presence,json.dumps(bad))
  assert fails(lambda:mod.observe(folder,presence,"hiltest",idkey,target,True))
  bad["source_ip"]="127.0.0.1"
  write_private(presence,json.dumps(bad))
  admitted=json.loads((folder/"hostkey-admission.json").read_text())
  fake=admitted.copy();fake["host_key_sha256"]="SHA256:invalid"
  write_private(folder/"hostkey-admission.json",json.dumps(fake))
  assert fails(lambda:mod.observe(folder,presence,"hiltest",idkey,target,True))
  write_private(folder/"hostkey-admission.json",json.dumps(admitted))
  native_remote={
    "schema":"cre.jfl.local-hil-remote-observation/1",
    "model":"NVIDIA Jetson Nano Developer Kit",
    "compatible":"nvidia,p3450-0000 nvidia,tegra210",
    "kernel":"synthetic-kernel-only",
    "l4t_release":"# R32 synthetic",
    "block_device_names":["mmcblk0"],"read_only":True,
    "private_fw_or_fuses_read":False,
    "privileged_commands_executed":False,"serial_numbers_read":False
  }
  seen=[]
  def mock_run(argv,**kwargs):
   seen.append((argv,kwargs))
   return subprocess.CompletedProcess(argv,0,json.dumps(native_remote).encode(),b"")
  with patch.object(mod.subprocess,"run",side_effect=mock_run):
   result=mod.observe(folder,presence,"hiltest",idkey,target,True)
  assert result["pass"] is True and target.exists()
  received=json.loads(target.read_text())
  assert received["hostkey_pinned"] is True and received["remote_mutation_authority"] is False
  assert received["physical_image_changed"] is False
  assert target.stat().st_mode&0o777==0o600
  assert len(seen)==1
  argv,kwargs=seen[0]
  assert "StrictHostKeyChecking=yes" in argv
  assert ("UserKnownHostsFile="+str(known)) in argv
  assert ("HostKeyAlias="+did) in argv
  assert "PasswordAuthentication=no" in argv
  assert "-T" in argv
  assert "root@127.0.0.1" not in argv
  assert kwargs["input"]==mod.REMOTE_SCRIPT.encode()
  assert "flash" not in kwargs["input"].decode().lower() or "flash" in "private_fw_or_fuses_read"
  assert fails(lambda:mod.observe(folder,presence,"hiltest",idkey,target,True))
  print(json.dumps({
    "pass":True,"fidelity":"SYNTHETIC_PINNING_AND_MOCKED_SSH_ONLY",
    "local_ephemeral_host_key":True,"real_ssh_host_not_contacted":True,
    "actual_known_hosts_pin":True,"strict_ssh_contract":True,
    "read_only_fixed_remote_program":True,"no_root_or_password":True,
    "forged_presence_refused":True,"wrong_hostkey_refused":True,
    "overwrite_refused":True,"private_receipt_0600":True,
    "real_jetson_hil":False,"live_remote_actuator_admitted":False
  },indent=2))
if __name__=="__main__":
 main()
