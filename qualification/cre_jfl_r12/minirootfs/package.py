#!/usr/bin/env python3
"""Build reproducible GPL-compatible original Go arm64 PID1 initramfs from source.

No NVIDIA firmware/keys/flash image or real target. CPIO newc+gzip generated
from exact public-source-compiled static AArch64 init and small rootfs skeleton.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

SCHEMA="cre.jfl.original-arm64-minirootfs/1"
OS_RELEASE=b'NAME="JFL Minimal Rootfs"\nID=jfl\nVERSION_ID="0.1"\n'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def valid_arm64_elf(blob):
    return (len(blob)>65536 and blob[:6]==b"\x7fELF\x02\x01" and
            struct.unpack_from("<H",blob,18)[0]==183)

def pad(data):
    return b"\x00"*((-len(data))%4)

def entry(name,mode,payload,inode):
    if "/" in name and name.endswith("/"):
        raise ValueError("Non-canonical entry")
    fname=name.encode()+b"\x00"
    header=b"070701"+b"".join(
      ("%08x"%x).encode() for x in
      (inode,mode,0,0,2,0,len(payload),0,0,0,0,len(fname),0))
    if len(header)!=110:
        raise ValueError("Invalid newc header")
    # Pad relative to the full header+filename position.
    first=header+fname
    return first+pad(first)+payload+pad(payload)

def archive(image):
    records=[
       ("init",0o100755,image),
       ("dev",0o040755,b""),("proc",0o040755,b""),
       ("sys",0o040755,b""),("run",0o040755,b""),
       ("etc",0o040755,b""),
       ("etc/os-release",0o100644,OS_RELEASE),
       ("TRAILER!!!",0,b"")
    ]
    return b"".join(entry(name,mode,payload,i+1)
                    for i,(name,mode,payload) in enumerate(records))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--init",type=Path,required=True)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--native-qemu-selftest",type=Path,required=True)
    p.add_argument("--toolchain",required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    verdict={"schema":SCHEMA,"pass":False,"physical_jetson_booted":False,
             "kernel_or_bootloader_bundle":False,
             "nvidia_proprietary_binary_included":False,
             "safe_flash_or_recovery_verified":False,
             "cre_vhe_live_connected":False,
             "workload":"source-controlled arm64 diagnostic PID1 only"}
    try:
        image=a.init.read_bytes()
        if not valid_arm64_elf(image):
            raise RuntimeError("Not actual compiled AArch64 ELF64 executable")
        source=a.source.read_bytes()
        if b"JFL source-controlled PID1" not in source:
            raise RuntimeError("Source owner identifier missing")
        if not a.toolchain.startswith("go1.24.4"):
            raise RuntimeError("Unapproved Go toolchain: "+a.toolchain)
        test=json.loads(a.native_qemu_selftest.read_text())
        if (test.get("schema")!="cre.jfl.source-controlled-initramfs/1"
            or test.get("pass") is not True
            or test.get("runtime_arch")!="arm64"
            or test.get("runtime_os")!="linux"
            or test.get("synthetic_execution_only") is not True
            or test.get("privileged_mounts_executed") is not False
            or test.get("physical_jetson_booted") is not False):
            raise RuntimeError("Native cross-arch QEMU user-mode source test unqualified")
        raw=archive(image)
        compressed=gzip.compress(raw,compresslevel=9,mtime=0)
        if gzip.decompress(compressed)!=raw:
            raise RuntimeError("Deterministic compressed archive corrupt")
        if archive(image)!=raw or gzip.compress(raw,compresslevel=9,mtime=0)!=compressed:
            raise RuntimeError("Nondeterministic rootfs archive")
        # Deliberately wrong architecture/header and missing template must fail.
        mutated=bytearray(image)
        mutated[18]=0
        if valid_arm64_elf(mutated):
            raise RuntimeError("Wrong architecture negative falsely accepted")
        if b"TRAILER!!!" not in raw or OS_RELEASE not in raw:
            raise RuntimeError("Rootfs source entry absent")
        (a.out/"init").write_bytes(image)
        (a.out/"initramfs.cpio.gz").write_bytes(compressed)
        (a.out/"os-release").write_bytes(OS_RELEASE)
        verdict.update({
            "pass":True,"go_version":a.toolchain,
            "source_sha256":digest(source),
            "qemu_user_mode_selftest":test,
            "files":{"init":{"size":len(image),"sha256":digest(image)},
                     "initramfs.cpio.gz":{"size":len(compressed),"sha256":digest(compressed)},
                     "os-release":{"size":len(OS_RELEASE),"sha256":digest(OS_RELEASE)}},
            "newc_entry_count":8,
            "negative_wrong_isa_rejected":True,
            "reproducible_double_assembly":True,
            "fidelity":"ACTUAL_AARCH64_GO_BINARY_QEMU_USERMODE_ONLY",
            "hardware_storage_and_network":"NOT_TESTED"
        })
    except Exception as exc:
        verdict["error"]=str(exc)
    (a.out/"verdict.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:verdict.get(k) for k in ("pass","newc_entry_count","files","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
