#!/usr/bin/env python3
"""R16 local-only Nano HIL pair + pinned-hostkey SSH read-only sensor.

Does not make the cloud/chat reach the LAN. Hardware control requires an owner
local actor and explicit trust pin. Never obtains flash/fuse/serial/firmware.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

SCHEMA="cre.jfl.local-hil-pinned-ssh-readonly/1"
ACK="I_AUTHORIZE_LOCAL_HIL_HOSTKEY_PAIRING"
KEYLINE=re.compile(r"^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: .*)?$")
DEVID=re.compile(r"^jfl-nano-[0-9a-f]{24}$")
USER=re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
REMOTE_SCRIPT="""import json, pathlib, os
def read(path):
 try:
  return pathlib.Path(path).read_bytes()[:320].decode("utf8","replace").replace(chr(0)," ").strip()
 except (OSError,UnicodeError):
  return "UNKNOWN"
def names(path):
 try:
  return sorted(n.name for n in pathlib.Path(path).iterdir() if n.name.isalnum())[:32]
 except OSError:
  return []
print(json.dumps({"schema":"cre.jfl.local-hil-remote-observation/1",
 "model":read("/proc/device-tree/model"),
 "compatible":read("/proc/device-tree/compatible"),
 "kernel":read("/proc/sys/kernel/osrelease"),
 "l4t_release":read("/etc/nv_tegra_release"),
 "block_device_names":names("/sys/block"),
 "read_only":True,"private_fw_or_fuses_read":False,
 "privileged_commands_executed":False,"serial_numbers_read":False}))
"""

def private_file(path):
 if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode)&0o077:
  raise ValueError("required local private file mode 0600 and no symlink: "+str(path))
 return path

def no_overwrite(path):
 if path.exists() or path.is_symlink():
  raise ValueError("refuse to overwrite private pairing or evidence: "+str(path))

def write_private(path,data):
 no_overwrite(path)
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,"wb") as f:f.write(data)

def desc(folder):
 folder=folder.resolve()
 if folder==Path("/") or not folder.is_dir() or folder.is_symlink():
  raise ValueError("local controller directory invalid")
 data=json.loads(private_file(folder/"enrollment.json").read_text())
 secret=private_file(folder/"enrollment.key").read_bytes()
 if len(secret)!=32:
  raise ValueError("missing per-device enrollment secret")
 did=data.get("device_id")
 if not isinstance(did,str) or not DEVID.fullmatch(did):
  raise ValueError("invalid owner provisioned pseudonymous device identity")
 if data.get("remote_execution_enabled") is not False or data.get("ssh_host_key_verified") is not False:
  raise ValueError("unexpected existing SSH authority in original enrollment")
 return did

def hostpub(raw):
 m=KEYLINE.fullmatch(raw.decode("utf8").strip())
 if not m:raise ValueError("host SSH key not strict ED25519")
 b=base64.b64decode(m.group(1),validate=True)
 if not b.startswith(bytes.fromhex("0000000b")+"ssh-ed25519".encode()) or len(b)!=51:
  raise ValueError("malformed ed25519 host public key")
 return "ssh-ed25519 "+m.group(1)

def fingerprint(public):
 return "SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(public.split()[1])).digest()).decode().rstrip("=")

def pair(root,folder,apply,ack):
 did=desc(folder)
 root=root.resolve()
 if root==Path("/") or not (root/"etc/nv_tegra_release").is_file() or not (root/"etc/ssh").is_dir():
  raise ValueError("no stock Nano rootfs /etc/ssh host key location")
 host=root/"etc/ssh/ssh_host_ed25519_key"
 host_public=host.with_suffix(host.suffix+".pub")
 admission=folder/"hostkey-admission.json"
 known=folder/"known_hosts"
 no_overwrite(admission);no_overwrite(known)
 if not apply:
  return {"pass":True,"mode":"DRY_RUN_ONLY","host_key_would_be_generated":not host_public.exists(),
          "physical_jetson_seen":False,"remote_connection":False}
 if ack!=ACK:
  raise ValueError("local host key pairing needs explicit acknowledgement")
 if host.is_symlink() or host_public.is_symlink():
  raise ValueError("symlink host key in owner stock filesystem refused")
 if host.exists() and not host_public.exists():
  raise ValueError("existing host private key lacks public companion: refuse overwrite")
 if not host.exists():
  p=subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-C",did,
                   "-f",str(host)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
  if p.returncode:
   raise ValueError("cannot create one unique local stock SSH host key")
 if not host.is_file() or stat.S_IMODE(host.stat().st_mode)&0o077:
  raise ValueError("unsafe local host private key permissions")
 pub=hostpub(host_public.read_bytes())
 fp=fingerprint(pub)
 knownline=(did+" "+pub+"\n").encode()
 write_private(known,knownline)
 admissiondata={
  "schema":SCHEMA,"device_id":did,
  "host_key_algorithm":"ssh-ed25519",
  "host_key_sha256":fp,
  "known_host_alias":did,
  "known_hosts_file":str(known),
  "strict_host_key_checking_required":True,
  "stock_ssh_daemon_started":False,
  "local_remote_command_executed":False,
  "physical_jetson_booted":False,
  "carrier_revision_verified":False,
  "network_device_reached":False
 }
 write_private(admission,(json.dumps(admissiondata,sort_keys=True,indent=2)+"\n").encode())
 return {"pass":True,"mode":"LOCAL_OWNER_PINNED_HOSTKEY","device_id":did,
         "host_key_sha256":fp,"remote_connection":False,
         "stock_ssh_daemon_started":False}

def observe(folder,presence,ssh_user,identity,output,execute):
 did=desc(folder)
 if not USER.fullmatch(ssh_user) or ssh_user=="root":
  raise ValueError("non-root existing user required")
 r=json.loads(private_file(presence).read_text())
 if (r.get("schema")!="cre.jfl.local-hil-presence/1" or
     r.get("pass") is not True or
     r.get("status")!="ENROLLED_LOCAL_DEVICE_SEEN_READONLY" or
     r.get("device_id")!=did or
     r.get("device_commands_executed") is not False):
  raise ValueError("no authenticated local presence sensor")
 try:ip=ipaddress.ip_address(r["source_ip"])
 except (ValueError,KeyError,TypeError):
  raise ValueError("malformed LAN source address")
 if not (ip.is_private or ip.is_loopback) or ip.is_multicast or ip.is_unspecified:
  raise ValueError("source is not explicitly local/private")
 known=private_file(folder/"known_hosts")
 admission=json.loads(private_file(folder/"hostkey-admission.json").read_text())
 if (admission.get("schema")!=SCHEMA or
     admission.get("device_id")!=did or
     admission.get("known_host_alias")!=did or
     admission.get("strict_host_key_checking_required") is not True or
     admission.get("host_key_algorithm")!="ssh-ed25519"):
  raise ValueError("owner local host-key admission mismatch")
 pins=known.read_text().strip().splitlines()
 if len(pins)!=1 or not pins[0].startswith(did+" ssh-ed25519 "):
  raise ValueError("missing one specific known SSH host key")
 if fingerprint(hostpub(pins[0].split(" ",1)[1].encode()))!=admission.get("host_key_sha256"):
  raise ValueError("host identity fingerprint contradiction")
 private_file(identity)
 no_overwrite(output)
 if not execute:
  return {"pass":True,"mode":"DRY_RUN_ONLY","would_use_strict_known_hosts":True,
          "ssh_attempted":False,"physical_jetson_qualified":False}
 # An authenticated UDP source cannot authorize a shell. SSH must independently
 # pin the actual host key; there is no password, root, TTY or unbounded command.
 options=[
   "ssh","-T",
   "-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
   "-o","UserKnownHostsFile="+str(known),
   "-o","HostKeyAlias="+did,
   "-o","IdentitiesOnly=yes","-o","PasswordAuthentication=no",
   "-o","ConnectTimeout=5","-o","ConnectionAttempts=1",
   "-i",str(identity),"-p","22",ssh_user+"@"+str(ip),
   "python3","-"
 ]
 p=subprocess.run(options,input=REMOTE_SCRIPT.encode(),stdout=subprocess.PIPE,
                  stderr=subprocess.PIPE,timeout=15)
 if p.returncode:
  raise ValueError("strict SSH read-only observation refused (no trusted host or remote source)")
 if len(p.stdout)>8192:
  raise ValueError("bounded remote sensor response exceeded limit")
 d=json.loads(p.stdout.decode())
 if (d.get("schema")!="cre.jfl.local-hil-remote-observation/1" or
     d.get("read_only") is not True or
     d.get("private_fw_or_fuses_read") is not False or
     d.get("privileged_commands_executed") is not False or
     "Jetson" not in d.get("model","") or
     "tegra210" not in d.get("compatible","") or
     "nvidia" not in d.get("compatible","").lower()):
  raise ValueError("unexpected or unqualified remote Nano observation")
 evidence={
   "schema":SCHEMA,"pass":True,
   "status":"SIGNED_PRESENCE_PLUS_PINNED_SSH_READONLY_SENSOR",
   "hostkey_pinned":True,"ssh_non_root":True,"ssh_password_disabled":True,
   "device_id":did,"source_ip":str(ip),"remote":d,
   "hardware_carrier_rev":"UNKNOWN","boot_firmware_policy":"UNKNOWN",
   "stock_backup_and_recovery_verified":False,
   "physical_image_changed":False,
   "remote_mutation_authority":False,
   "flash_fuses_or_boot_env_written":False,
   "complete_real_hil_mvp_accepted":False
 }
 write_private(output,(json.dumps(evidence,sort_keys=True,indent=2)+"\n").encode())
 return {"pass":True,"mode":"PINNED_SSH_READONLY_LOCAL_OBSERVATION",
         "hardware_carrier_rev":"UNKNOWN","full_hil_accepted":False}

def main():
 p=argparse.ArgumentParser(description=__doc__)
 sub=p.add_subparsers(dest="cmd",required=True)
 pin=sub.add_parser("pair")
 pin.add_argument("--root",type=Path,required=True)
 pin.add_argument("--controller-dir",type=Path,required=True)
 pin.add_argument("--apply",action="store_true")
 pin.add_argument("--ack",default="")
 probe=sub.add_parser("probe")
 probe.add_argument("--controller-dir",type=Path,required=True)
 probe.add_argument("--presence",type=Path,required=True)
 probe.add_argument("--ssh-user",required=True)
 probe.add_argument("--ssh-private-key",type=Path,required=True)
 probe.add_argument("--output",type=Path,required=True)
 probe.add_argument("--execute",action="store_true")
 a=p.parse_args()
 try:
  r=pair(a.root,a.controller_dir,a.apply,a.ack) if a.cmd=="pair" else observe(
     a.controller_dir,a.presence,a.ssh_user,a.ssh_private_key,a.output,a.execute)
  print(json.dumps(r,sort_keys=True,indent=2))
  return 0
 except (OSError,ValueError,subprocess.TimeoutExpired,json.JSONDecodeError) as e:
  print("JFL_PINNED_SSH_HIL_REFUSED: "+str(e),file=sys.stderr)
  return 2
if __name__=="__main__":sys.exit(main())
