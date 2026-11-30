#!/usr/bin/env python3
"""R15 deterministic, public-safe source HIL bootstrap kit.

Contains no NVIDIA stock media, no per-device secret/SSH key, no cloud control,
and no flashable physical image. The *owner* locally overlays a verified stock
Nano SD rootfs; generated SSH/HMAC credentials never touch public GHA.
"""
import argparse, gzip, hashlib, io, json, tarfile, sys
from pathlib import Path

REQUIRED={
 "bin/jfl-hil-beacon-linux-arm64":"arm64",
 "bin/jfl-hil-beacon-linux-amd64":"amd64",
 "scripts/provision_stock_root.py":"file",
 "scripts/readonly_hil.py":"file",
 "scripts/make_pxe_stage.py":"file",
 "README.md":"file",
 "src/main.go":"file",
 "src/main_test.go":"file"
}
SCHEMA="cre.jfl.nano-local-hil-public-kit/1"

def sha(data):
 return hashlib.sha256(data).hexdigest()

def elf(data,expected):
 if len(data)<100000 or data[:6]!=b"\x7fELF\x02\x01":
  raise ValueError("actual executable ELF64 missing")
 machine=int.from_bytes(data[18:20],"little")
 if machine!=(183 if expected=="arm64" else 62):
  raise ValueError("wrong native Go executable ISA: "+expected)

def archive(files):
 dest=io.BytesIO()
 with gzip.GzipFile(fileobj=dest,mode="wb",filename="",mtime=0,compresslevel=9) as z:
  with tarfile.open(fileobj=z,mode="w",format=tarfile.USTAR_FORMAT) as t:
   for name,blob in sorted(files.items()):
    if name.startswith("/") or ".." in name.split("/") or len(blob)>15000000:
     raise ValueError("unsafe or unbounded kit member")
    info=tarfile.TarInfo(name)
    info.mode=0o755 if name.startswith("bin/") else 0o644
    info.uid=info.gid=0
    info.uname=info.gname=""
    info.mtime=0
    info.size=len(blob)
    t.addfile(info,io.BytesIO(blob))
 return dest.getvalue()

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--arm64",type=Path,required=True)
 p.add_argument("--amd64",type=Path,required=True)
 p.add_argument("--repo",type=Path,required=True)
 p.add_argument("--out",type=Path,required=True)
 a=p.parse_args()
 a.out.mkdir(parents=True,exist_ok=True)
 base=a.repo/"qualification"
 paths={
  "bin/jfl-hil-beacon-linux-arm64":a.arm64,
  "bin/jfl-hil-beacon-linux-amd64":a.amd64,
  "scripts/provision_stock_root.py":base/"cre_jfl_r15/provision_stock_root.py",
  "scripts/readonly_hil.py":base/"cre_jfl_r12/readonly_hil.py",
  "scripts/make_pxe_stage.py":base/"cre_jfl_r15/make_pxe_stage.py",
  "README.md":base/"cre_jfl_r15/README.md",
  "src/main.go":base/"cre_jfl_r15/hilbeacon/main.go",
  "src/main_test.go":base/"cre_jfl_r15/hilbeacon/main_test.go"
 }
 outcome={"schema":SCHEMA,"pass":False,"actual_jetson_booted":False,
   "full_vendor_stock_sd_image_included":False,"physical_flashing_performed":False,
   "real_controller_key_embedded":False,"user_ssh_private_key_embedded":False,
   "cloud_remote_control_activated":False,
   "source_local_overlay_only":True}
 try:
  if set(paths)!=set(REQUIRED):raise ValueError("missing kit assets")
  files={name:path.read_bytes() for name,path in paths.items()}
  if any(b"BEGIN OPENSSH PRIVATE KEY" in data or b"PRIVATE KEY-----" in data for data in files.values()):
   raise ValueError("unadmitted private key material in kit")
  for name in ("bin/jfl-hil-beacon-linux-arm64","bin/jfl-hil-beacon-linux-amd64"):
   elf(files[name],REQUIRED[name])
  checks={
   "owner_stock_image_not_included":not any(name.endswith(".img") for name in files),
   "cross_platform_elf_headers_verified":True,
   "tooling_source_and_readonly_collector_present":all(len(files[k])>100 for k in paths),
   "enrollment_secret_not_embedded":not any(name.endswith(".key") for name in files)
  }
  if not all(checks.values()):raise ValueError("failed public bootstrap disclosure controls")
  manifest={
   "schema":SCHEMA,"status":"PUBLIC_BOOTSTRAP_TOOLS_ONLY",
   "included_files":{name:{"bytes":len(body),"sha256":sha(body)}
                     for name,body in sorted(files.items())},
   "physical_jetson_tested":False,
   "stock_vendor_nvidia_image_included":False,
   "private_enrollment_secret_generated":False,
   "network_reachable_from_chatgpt":False,
   "remote_hardware_commands_enabled":False,
   "stock_sd_image_requirement":"owner-local NVIDIA matching Nano image and existing user",
   "pxe_bootloader_requisite":"existing U-Boot and explicitly admitted server/config",
   "kernel_dtb_physical_boot_qualified":False,
   "source_only":True
  }
  files["MANIFEST.json"]=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
  packed=archive(files)
  if packed!=archive(files):raise ValueError("non-deterministic kit build")
  with tarfile.open(fileobj=io.BytesIO(packed),mode="r:gz") as tf:
   if sorted(tf.getnames())!=sorted(files):raise ValueError("missing tar member")
   for name,blob in files.items():
    if tf.extractfile(name).read()!=blob:
     raise ValueError("tar readback mismatch at "+name)
  (a.out/"jfl-nano-local-hil-PUBLIC-BOOTSTRAP-KIT.tar.gz").write_bytes(packed)
  outcome.update({"pass":True,"files":manifest["included_files"],
     "kit_tar_sha256":sha(packed),"kit_tar_bytes":len(packed),
     "negative_and_privacy_controls":checks})
 except Exception as error:outcome["error"]=str(error)
 (a.out/"verdict.json").write_text(json.dumps(outcome,indent=2,sort_keys=True)+"\n")
 print(json.dumps({key:outcome.get(key) for key in
       ("pass","kit_tar_sha256","kit_tar_bytes","negative_and_privacy_controls","error")},indent=2))
 return 0 if outcome["pass"] else 1
if __name__=="__main__":
 sys.exit(main())
