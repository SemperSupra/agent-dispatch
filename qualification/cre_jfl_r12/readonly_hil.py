#!/usr/bin/env python3
"""Read-only Jetson identity/boot inventory for an admitted local owner actor.

This CLI DOES NOT assess fuse state, secure-boot authority, firmware loadability
or recovery. It never invokes flash/boot/privileged operations or network APIs.
Output remains PRIVATE on the local host; do not put real results in public CI.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

SCHEMA="cre.jfl.owner-device-readonly-inventory/1"
SAFE_LABEL=re.compile(r"^[a-zA-Z0-9._+-]{1,64}$")

def text(path,max_bytes=1024):
    try:
        content=path.read_bytes()[:max_bytes]
        return content.decode("utf-8",errors="replace").replace("\x00"," ").strip()[:240]
    except (FileNotFoundError,PermissionError,IsADirectoryError):
        return None

def labels(path,limit=40):
    try:
        return sorted(x.name for x in path.iterdir()
                      if SAFE_LABEL.fullmatch(x.name) and x.name not in ("loop0",))[:limit]
    except (FileNotFoundError,PermissionError):
        return []

def capture(root):
    model=text(root/"proc/device-tree/model")
    compatible=text(root/"proc/device-tree/compatible")
    if not model or "jetson" not in model.lower() or "nvidia" not in (compatible or "").lower():
        raise ValueError("No admitted Jetson device-tree model/compatible at this root")
    reported_soc=("tegra210" if "tegra210" in compatible else
                  "tegra186" if "tegra186" in compatible else
                  "tegra194" if "tegra194" in compatible else "UNKNOWN")
    osfile=text(root/"etc/os-release",4096)
    match=re.search(r'(?m)^PRETTY_NAME=(?:"([^"]+)"|(.+))$',osfile or "")
    distro=(match.group(1) or match.group(2))[:100] if match else "UNKNOWN"
    devmode="REAL_ROOT_READONLY_OBSERVATION" if root==Path("/") else "SYNTHETIC_FIXTURE_ONLY"
    return {
       "schema":SCHEMA,
       "pass":True,
       "mode":devmode,
       "source":"local_readonly_device_tree_and_filesystem_names",
       "model":model,
       "compatible":compatible,
       "soc_candidate":reported_soc,
       "kernel_release":text(root/"proc/sys/kernel/osrelease") or "UNKNOWN",
       "distro":distro,
       "block_device_names":labels(root/"sys/block"),
       "boot_directory_entry_names":labels(root/"boot"),
       "carrier_revision":"UNKNOWN_NOT_INVENTORIED",
       "board_fused_identity":"NOT_READ",
       "security_keys":"NEVER_COLLECTED",
       "device_serial_number":"NEVER_COLLECTED",
       "network_mac_address":"NEVER_COLLECTED",
       "secure_boot_state":"UNKNOWN_NOT_INFERRED",
       "firmware_slot_hashes":"NOT_COLLECTED",
       "stock_backup_verified":False,
       "recovery_transport_verified":False,
       "reversible_boot_proven":False,
       "physical_image_modified":False,
       "flash_fuse_network_or_reboot_actions":False,
       "boot_loadability_admitted":False,
       "hardware_ownership_verified":False,
       "next_required_human_or_local_actor_gate":
           "Independent board/carrier revision and owner-access check, stock backup, "
           "supported read-only recovery path and safe rollback plan before any write"
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path("/"),
                   help="Root for read-only observation; alternate roots are TEST FIXTURES only.")
    p.add_argument("--output",type=Path,required=True,
                   help="Explicit PRIVATE local JSON path. Existing files are never replaced.")
    a=p.parse_args()
    if a.output.exists():
        print("REFUSED: output already exists",file=sys.stderr)
        return 2
    try:
        result=capture(a.root.resolve())
    except ValueError as e:
        print("REFUSED: "+str(e),file=sys.stderr)
        return 2
    a.output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    encoded=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    old_umask=os.umask(0o077)
    try:
        fd=os.open(a.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(encoded)
    finally:
        os.umask(old_umask)
    if stat.S_IMODE(a.output.stat().st_mode)!=0o600:
        raise RuntimeError("Private output permissions not enforced")
    print(json.dumps({"pass":True,"schema":SCHEMA,
                      "mode":result["mode"],
                      "private_local_file_created":True,
                      "physical_compatibility_qualified":False,
                      "firmware_or_fuse_modified":False},sort_keys=True))
    return 0

if __name__=="__main__":
    sys.exit(main())
