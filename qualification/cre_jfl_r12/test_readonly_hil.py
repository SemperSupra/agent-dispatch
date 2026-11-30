#!/usr/bin/env python3
"""Offline safety qualification of owner HIL read-only collector.

All test device files are synthetic temporary fixtures, never real hardware.
"""
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

PROBE=Path(__file__).with_name("readonly_hil.py")
def put(root,name,data):
    f=root/name
    f.parent.mkdir(parents=True,exist_ok=True)
    f.write_bytes(data)
def call(root,out):
    return subprocess.run([sys.executable,str(PROBE),"--root",str(root),
                           "--output",str(out)],capture_output=True,text=True,timeout=10)
def main():
    with tempfile.TemporaryDirectory() as d:
        base=Path(d)
        root=base/"fake-board"
        put(root,"proc/device-tree/model",b"NVIDIA Jetson Nano Developer Kit\x00")
        put(root,"proc/device-tree/compatible",b"nvidia,p3450-0000\x00nvidia,tegra210\x00")
        put(root,"proc/sys/kernel/osrelease",b"5.10.0-fake-only\n")
        put(root,"etc/os-release",b'PRETTY_NAME="Synthetic Fixture Linux"\n')
        (root/"sys/block/mmcblk0").mkdir(parents=True)
        put(root,"boot/Image",b"public synthetic fixture only")
        out=base/"private"/"observation.json"
        first=call(root,out)
        if first.returncode or not out.is_file():
            raise RuntimeError("Synthetic positive not observed: "+first.stderr)
        data=json.loads(out.read_text())
        assert data["pass"] is True and data["mode"]=="SYNTHETIC_FIXTURE_ONLY"
        assert data["soc_candidate"]=="tegra210"
        assert data["stock_backup_verified"] is False and data["reversible_boot_proven"] is False
        assert data["flash_fuse_network_or_reboot_actions"] is False
        assert data["device_serial_number"]=="NEVER_COLLECTED"
        assert data["boot_loadability_admitted"] is False
        assert data["block_device_names"]==["mmcblk0"]
        assert stat.S_IMODE(out.stat().st_mode)==0o600
        previous=out.read_bytes()
        duplicate=call(root,out)
        assert duplicate.returncode==2 and out.read_bytes()==previous
        absent=call(base/"not-a-device",base/"private"/"absent.json")
        assert absent.returncode==2 and not (base/"private"/"absent.json").exists()
        no_compatible=base/"wrong-hardware"
        put(no_compatible,"proc/device-tree/model",b"NVIDIA Jetson Nano Developer Kit\x00")
        put(no_compatible,"proc/device-tree/compatible",b"other,board\x00")
        denied=call(no_compatible,base/"private"/"denied.json")
        assert denied.returncode==2 and not (base/"private"/"denied.json").exists()
        print(json.dumps({"pass":True,"scope":"SYNTHETIC_FIXTURE_ONLY",
                          "positive_readonly_inventory":True,
                          "private_output_0600":True,
                          "negative_overwrite":True,
                          "negative_absent_device":True,
                          "negative_unqualified_hardware":True,
                          "physical_jetson_tested":False},indent=2))
if __name__=="__main__":
    main()
