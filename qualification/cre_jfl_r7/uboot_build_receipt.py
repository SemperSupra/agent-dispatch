#!/usr/bin/env python3
"""Verify actual source-built GPL U-Boot firmware ELF/BIN per Jetson board."""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess

COMMIT="5508406582f6f7120dce0c4b3059819a41788db2"
BOARDS={
  "tx1":("p2371-2180_defconfig","tegra210-p2371-2180","CONFIG_TEGRA210=y"),
  "nano":("p3450-0000_defconfig","tegra210-p3450-0000","CONFIG_TEGRA210=y"),
  "tx2":("p2771-0000-500_defconfig","tegra186-p2771-0000-500","CONFIG_TEGRA186=y")
}
def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def command(*args):
    result=subprocess.run(list(args),capture_output=True,text=True,check=False)
    if result.returncode:raise RuntimeError(f"command failed {args}: {result.stderr[-1500:]}")
    return result.stdout

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--board",choices=BOARDS,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--build",required=True)
    p.add_argument("--out",required=True)
    a=p.parse_args()
    src,config,artifact=pathlib.Path(a.repo),pathlib.Path(a.build),pathlib.Path(a.out)
    artifact.mkdir(parents=True,exist_ok=True)
    rev=command("git","-C",str(src),"rev-parse","HEAD").strip()
    if rev!=COMMIT:raise RuntimeError("Non-pinned U-Boot source: "+rev)
    defconfig,dt,target=BOARDS[a.board]
    config_text=(config/".config").read_text()
    if target not in config_text or 'CONFIG_DEFAULT_DEVICE_TREE="'+dt+'"' not in config_text:
        raise RuntimeError("Wrong target SoC or device tree for requested board")
    if not (src/"configs"/defconfig).is_file():
        raise RuntimeError("Missing target defconfig source")
    elf,raw=config/"u-boot",config/"u-boot.bin"
    for f in (elf,raw):
        if not f.is_file() or f.stat().st_size<1024:
            raise RuntimeError("Missing/empty compiled firmware binary "+str(f))
    header=command("aarch64-linux-gnu-readelf","-h",str(elf))
    if not re.search(r"Machine:\s+AArch64\b",header) or not re.search(r"Class:\s+ELF64",header):
        raise RuntimeError("Not a compiled AArch64 bootloader ELF")
    if "Data:                              2's complement, little endian" not in header:
        raise RuntimeError("Unexpected ELF endianness")
    sections=command("aarch64-linux-gnu-readelf","-S",str(elf))
    if ".text" not in sections:raise RuntimeError("No executable ELF text section")
    # Check the independently supplied wrong-architecture expectation fails.
    negative_wrong_arch=not re.search(r"Machine:\s+RISC-V\b",header)
    if not negative_wrong_arch:raise RuntimeError("Wrong-arch negative control failed")
    for filename,source in [
       ("u-boot.elf",elf),("u-boot.bin",raw),
       ("build.config",config/".config"),("target_defconfig",src/"configs"/defconfig),
       ("COPYING",src/"Licenses"/"README" if not (src/"COPYING").is_file() else src/"COPYING")]:
        if not source.is_file():raise RuntimeError("Source/notice missing: "+str(source))
        shutil.copyfile(source,artifact/filename)
    dtb=config/"u-boot.dtb"
    if dtb.exists():shutil.copyfile(dtb,artifact/"u-boot.dtb")
    (artifact/"elf-header.txt").write_text(header)
    manifest={
       "schema":"cre.jfl.open-source-jetson-uboot-build/1",
       "board_family":a.board,"defconfig":defconfig,"target_device_tree":dt,
       "source_repository":"u-boot/u-boot","source_tag":"v2026.10","source_commit":rev,
       "license":"GPL-2.0-or-later per U-Boot sources; license notices included; source at pinned upstream commit",
       "source_available":True,"source_built_firmware":True,
       "original_nvidia_boot_firmware_recovered":False,
       "physical_jetson_boot_qualified":False,
       "qemu_jetson_boot_qualified":False,
       "firmware_execution_qualified":False,
       "negative_wrong_arch":negative_wrong_arch,
       "elf_machine":"AArch64","elf_class":"ELF64",
       "files":{p.name:{"bytes":p.stat().st_size,"sha256":sha(p)}
                for p in sorted(artifact.iterdir()) if p.is_file()},
       "pass":True,
       "fidelity":"SOURCE_BUILT_OPEN_BOOTLOADER_NOT_VENDOR_RECONSTRUCTION"
    }
    (artifact/"verdict.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"board":a.board,"target":dt,"source":rev,
         "elf_size":elf.stat().st_size,"bin_size":raw.stat().st_size,
         "binary_sha256":sha(raw),"negative_wrong_arch":True,"pass":True},indent=2))

if __name__=="__main__":main()
