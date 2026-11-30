#!/usr/bin/env python3
"""R15 Nano U-Boot PXELINUX candidate; never run DHCP, TFTP or modify boot env.

Use real source-built kernel+DTB+original initramfs pinned receipts. An existing
compatible Nano QSPI/SD bootloader MUST enter PXE before this is usable.
Do not treat candidate source DTS as verified carrier-board or hardware parity.
"""
import argparse, hashlib, json, shutil, sys
from pathlib import Path

PINS={
 "Image":("d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5",38246912),
 "tegra210-p3450-0000.dtb":("794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0",84229),
 "initramfs.cpio.gz":("1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6",748218)
}
PXE_CONF="""DEFAULT jfl-readonly
PROMPT 1
TIMEOUT 0
MENU TITLE JFL MANUAL-ONLY Nano GPL source evaluation
LABEL jfl-readonly
 MENU LABEL JFL original ARM64 Linux / diagnostic PID1, physical NOT qualified
 LINUX Image
 FDT tegra210-p3450-0000.dtb
 INITRD initramfs.cpio.gz
 APPEND BOOTARGS_PLACEHOLDER rdinit=/init jfl-pxe-source-eval=1
""".replace("BOOTARGS_PLACEHOLDER",chr(36)+"{cbootargs}")

def sha(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for chunk in iter(lambda:f.read(1048576),b""):h.update(chunk)
 return h.hexdigest()
def only(root,name):
 files=[x for x in Path(root).rglob(name) if x.is_file()]
 if len(files)!=1:raise ValueError("expected exactly one source-evidenced "+name)
 return files[0]

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--kernel",type=Path,required=True)
 p.add_argument("--rootfs",type=Path,required=True)
 p.add_argument("--board",choices=("nano-a02","nano-b01"),required=True)
 p.add_argument("--out",type=Path,required=True)
 a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
 verdict={"schema":"cre.jfl.nano-manual-pxe-candidate/1","pass":False,
  "board_claimed":a.board,"actual_board_rev_observed":False,"qspi_bootloader_supported":False,
  "physical_boot_tested":False,"network_boot_tested":False,
  "dhcp_service_started":False,"tftp_service_started":False,
  "pxe_default_installed":False,"ssh_controller_connected":False,
  "actual_carrier_dtb_qualified":False,"boot_flash_or_fuse_touched":False,
  "original_linux_pid1_has_network":False}
 try:
  k=json.loads(only(a.kernel,"verdict.json").read_text())
  r=json.loads(only(a.rootfs,"verdict.json").read_text())
  if (k.get("schema")!="cre.jfl.owner-linux-source-built/1" or k.get("pass") is not True or
      k.get("board")!="nano" or k.get("physical_jetson_boot") is not False or
      r.get("schema")!="cre.jfl.original-arm64-minirootfs/1" or r.get("pass") is not True or
      r.get("physical_jetson_booted") is not False):
   raise ValueError("unqualified source-built Nano receipts")
  dst=a.out/"tftp-CANDIDATE-NOT-DEPLOYED";dst.mkdir()
  files={}
  for name,(want,length) in PINS.items():
   root=a.rootfs if name.endswith(".gz") else a.kernel
   manifest=r if name.endswith(".gz") else k
   source=only(root,name)
   measured=manifest.get("files",{}).get(name,{})
   if (source.stat().st_size!=length or sha(source)!=want or
       measured.get("sha256")!=want or
       measured.get("size_bytes",measured.get("size"))!=length):
    raise ValueError("changed source-built binary or manifest: "+name)
   shutil.copyfile(source,dst/name)
   if sha(dst/name)!=want:raise ValueError("copied source integrity mismatch")
   files[name]={"sha256":want,"bytes":length}
  cfg=dst/"pxelinux.cfg";cfg.mkdir()
  staged=cfg/"JFL-CANDIDATE-NOT-DEFAULT.cfg"
  staged.write_text(PXE_CONF)
  if (cfg/"default").exists() or "APPEND "+chr(36)+"{cbootargs}" not in staged.read_text():
   raise ValueError("automatic PXE activation or U-Boot bootargs substitution error")
  manifest={
   "schema":"cre.jfl.nano-manual-pxe-candidate/1","pass":True,
   "source_binaries":files,"source_motherboard":"Nano p3450-0000 DTS source-only",
   "board_carrier_rev":a.board,"actual_board_rev_verified":False,
   "pxe_config_relative_path":"pxelinux.cfg/JFL-CANDIDATE-NOT-DEFAULT.cfg",
   "pxe_config_sha256":sha(staged),"automatic_boot_default_created":False,
   "firmware_stage":"Requires already working U-Boot PXELINUX/DHCP/TFTP; not bare-wire BootROM",
   "stock_qspi_and_sd_firmware_untouched":True,"network_server_started":False,
   "no_ssh_or_dhcp_in_original_initramfs":True,"bootable_on_physical_nano":False,
   "conditional_readiness":"Promote to live default only after authenticated board/stock bootloader, isolated TFTP, serial observation and recovery are confirmed"}
  (a.out/"candidate-manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
  verdict["pass"]=True;verdict["source_binaries"]=files
  verdict["manual_only_config"]=staged.name
 except Exception as e:verdict["error"]=str(e)
 (a.out/"verdict.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
 print(json.dumps({k:verdict.get(k) for k in ("pass","manual_only_config","error")},indent=2))
 return 0 if verdict["pass"] else 1
if __name__=="__main__":sys.exit(main())
