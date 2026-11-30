#!/usr/bin/env python3
"""JFL R21 public-safe unified owner-local HIL kit with exact GPT and UART sources.

Takes only the EXACT previously qualified public original Go ARM64+AMD64
beacon kit and pinned public source for R15/R16/R17/R18. Never includes
NVIDIA stock SD media, generated device keys or owner-local private data.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import sys

OLD_SHA="c3c0c9117ae28b13092fda6c9a66a951b51abfdaa700186644eb8e1411d26090"
OLD_NAME="jfl-nano-local-hil-PUBLIC-BOOTSTRAP-KIT.tar.gz"
OUT_NAME="jfl-nano-LOCAL-HIL-R21-GPT-UART-NO-VENDOR-IMAGE.tar.gz"
SCHEMA="cre.jfl.unified-public-local-hil-kit/2"
BASE_BINARIES=[
  "bin/jfl-hil-beacon-linux-arm64",
  "bin/jfl-hil-beacon-linux-amd64",
]
PATHS=[
 "qualification/cre_jfl_r12/readonly_hil.py",
 "qualification/cre_jfl_r15/README.md",
 "qualification/cre_jfl_r15/hilbeacon/main.go",
 "qualification/cre_jfl_r15/hilbeacon/main_test.go",
 "qualification/cre_jfl_r15/make_pxe_stage.py",
 "qualification/cre_jfl_r15/provision_stock_root.py",
 "qualification/cre_jfl_r16/README.md",
 "qualification/cre_jfl_r16/pinned_ssh.py",
 "qualification/cre_jfl_r17/README.md",
 "qualification/cre_jfl_r17/stock_sd_factory.py",
 "qualification/cre_jfl_r18/README.md",
 "qualification/cre_jfl_r18/watch_once.py",
 "qualification/cre_jfl_r20/nano_gpt_app.py",
 "qualification/cre_jfl_r20/local_uart.py",
 "qualification/cre_jfl_r20/README-UART.md",
]
GUIDE="""# Jetson Nano owner-local HIL R21 (GPT + UART) — START HERE

This is a PUBLIC **source and tool kit**, NOT an NVIDIA stock SD image,
flashable release, replacement firmware, router/PXE server or credential
bundle. The kit contains public-source compiled Go ARM64 device beacon and
AMD64 owner-local listener, original read-only HIL code, private pairing
helpers, offline image factory and one-shot HIL watcher. No private keys,
SSH identities, user passwords, vendor firmware, NVIDIA SD image or actual
owner hardware are packaged.

## Minimal local path

1. Acquire the matching official Jetson Nano Developer Kit stock SD image
   DIRECTLY FROM NVIDIA on your OWN computer, and preserve a working spare
   original. The R17 local image factory needs an already-created ordinary
   stock OS user (a fresh image waiting for OEM setup is not admitted).
   Check actual Nano A02/B01, L4T/QSPI version, APP partition and recovery.
2. On an owner Linux controller, create an Ed25519 SSH owner key if you
   do not already have one. Keep its PRIVATE half private. Have a static
   private LAN controller address. Do not use this chat to transmit keys.
3. Review local R17 instructions:
       qualification/cre_jfl_r17/README.md
   and run the dry-run R17 owner image factory from the kit:
       python3 qualification/cre_jfl_r17/stock_sd_factory.py --help
   using a locally supplied official stock .img, a NEW output .img name,
   the R15 ARM64 device beacon in bin/, the R12 read-only collector
   and your EXISTING stock username + SSH PUBLIC key. Then explicitly
   approve the local --apply --ack only after verifying all boundaries.
4. Write the completed private image to a SPARE SD card under the owner's
   chosen imaging tool; insert it and boot with Ethernet while observing
   UART/recovery. No known physical Nano boot, flash or rollback has been
   qualified in public cloud.
5. Review R18 instructions:
       qualification/cre_jfl_r18/README.md
   Start a bounded local presence watcher (no remote SSH by default):
       python3 qualification/cre_jfl_r18/watch_once.py --help
   using bin/jfl-hil-beacon-linux-amd64 and the NEW PRIVATE enrollment
   directory. This awaits only the per-device authenticated HMAC packet.
   For an explicitly approved single nonroot read-only SSH inventory,
   use the documented --execute --ack gate after the owner-local host key
   is pinned and the stock OS sshd is already enabled.
6. The existing CRE/Agent Dispatch owner-local actor may run these
   bounded steps under DLE authority and transfer SANITIZED status only.

Manual-only Nano PXE candidate source:
       qualification/cre_jfl_r15/make_pxe_stage.py
and R15 instructions. PXE requires an ALREADY WORKING U-Boot configured
for DHCP/TFTP; plugging a device into arbitrary Ethernet alone does not
change BootROM or make it PXE boot. No FRITZ DHCP modification is made.

## R21: multi-partition Nano GPT and real local serial evidence

The locally sourced official Jetson Nano SD raw image can contain a GPT
partition #1 labeled APP and multiple separate boot-stage partitions.
Do not treat it as the old single MBR fixture. The R20 source inside
this kit adds an explicitly selected `--mount-backend kernel-loop-nano-gpt`
option to the R17 factory; it requires a Linux root-capable **local** host,
exact one APP #1, source-known boot labels and ext4 geometry, and checks
all original bytes OUTSIDE APP before/after any allowed rootfs overlay.
The default libguestfs path remains separate. Never infer that a real
vendor image has been verified just because source-matched synthetic GPT
passed the public free runner.

For physical boot evidence, the source-only
`qualification/cre_jfl_r20/local_uart.py` opens only a specifically
chosen /dev/serial/by-id USB UART in **read-only** bounded mode; it
writes private host 0600 UART evidence and does NOT attest device boot
or send serial control bytes. Review `qualification/cre_jfl_r20/README-UART.md`.
The actual source-built GPL ARM64 Linux plus original Go PID1 booted
from a synthetic disk root under generic QEMU ARM virt **without an
initramfs**, but did NOT pass through a Tegra/NVIDIA BootROM/QSPI/SDMMC
or a physical Nano. The real Nano source rootfs, matching firmware,
serial/recovery, owner-local private pairing and rollback remain separate
acceptance gates.

## Required security and fidelity invariants

- Private per-device HMAC secret and SSH host/private keys are generated
  LOCAL ONLY, mode 0600; do not clone enrolled image to multiple devices.
- No generic remote shell, cloud tunnel, credential broker, flash/fuse/
  reboot actuator or unauthenticated listener is implemented.
- A valid signed presence is a sensor, not ownership/secure-boot proof.
  R16 separately pins the OS SSH host key; R18 allows only fixed read-only
  remote inventory, with opt-in one-session authorization.
- Actual NVIDIA stock SD image conversion, host libguestfs, first OEM
  user and actual Nano boot/rollback remain NOT TESTED on this cloud runner.
- This kit cannot make ChatGPT itself see your LAN. An owner-controlled
  computer with an admitted local actor must execute it.
"""

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def read_baseline(root):
    matches=[p for p in Path(root).rglob(OLD_NAME) if p.is_file()]
    if len(matches)!=1:
        raise ValueError("Exactly one previously qualified public R15 kit required")
    source=matches[0]
    if sha(source.read_bytes())!=OLD_SHA:
        raise ValueError("Previously qualified R15 signed source kit hash mismatch")
    with tarfile.open(source,"r:gz") as tf:
        files={}
        for member in tf.getmembers():
            if (not member.isfile() or member.name.startswith("/")
                    or ".." in member.name.split("/")):
                raise ValueError("Unsafe path inside original public HIL kit")
            f=tf.extractfile(member)
            if f is None:
                raise ValueError("Missing source member")
            files[member.name]=f.read()
    original=json.loads(files.get("MANIFEST.json",b"{}"))
    if original.get("schema")!="cre.jfl.nano-local-hil-public-kit/1":
        raise ValueError("Original source manifest schema changed")
    expected=original.get("included_files",{})
    if not isinstance(expected,dict) or len(expected)<8:
        raise ValueError("Original source catalog absent")
    for name,e in expected.items():
        if name not in files or sha(files[name])!=e.get("sha256") or len(files[name])!=e.get("bytes"):
            raise ValueError("Original public source/binary manifest contradicted: "+name)
    for name in BASE_BINARIES:
        if name not in files:
            raise ValueError("Original qualified Go binary absent: "+name)
        machine=183 if name.endswith("arm64") else 62
        if files[name][:6]!=bytes.fromhex("7f454c460201") or int.from_bytes(files[name][18:20],"little")!=machine:
            raise ValueError("Wrong actual Go platform executable: "+name)
    return files

def archive(files):
    stream=io.BytesIO()
    with gzip.GzipFile(fileobj=stream,mode="wb",filename="",mtime=0,compresslevel=9) as gz:
        with tarfile.open(fileobj=gz,mode="w",format=tarfile.USTAR_FORMAT) as tf:
            for name,payload in sorted(files.items()):
                if (name.startswith("/") or ".." in name.split("/")
                        or len(name)>98 or len(payload)>10*1024*1024):
                    raise ValueError("Unsafe or oversized member")
                info=tarfile.TarInfo(name)
                info.mode=0o755 if name.startswith("bin/") else 0o644
                info.uid=info.gid=0
                info.uname=info.gname=""
                info.mtime=0
                info.size=len(payload)
                tf.addfile(info,io.BytesIO(payload))
    return stream.getvalue()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-kit",type=Path,required=True)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    verdict={
        "schema":SCHEMA,"pass":False,
        "physical_jetson_tested":False,
        "official_vendor_stock_sd_included":False,
        "private_enrollment_keys_included":False,
        "real_ssh_host_contacted":False,
        "remote_hardware_mutation_enabled":False,
        "production_flashable_image":False,
    }
    try:
        baseline=read_baseline(a.old_kit)
        # A new single distribution is discoverable by source-qualified public
        # repo paths; keep all relative imports in place, not flattened.
        files={name:baseline[name] for name in BASE_BINARIES}
        for name in PATHS:
            path=a.repo/name
            if not path.is_file() or path.stat().st_size<150:
                raise ValueError("Missing qualified public HIL source "+name)
            blob=path.read_bytes()
            if any(part in name for part in ("/README", "docs")) and len(blob)>200000:
                raise ValueError("Documentation bound exceeded")
            files[name]=blob
        # R15 baseline source must match source currently used to regenerate
        # the original binary and stock HIL overlay; no silent substitution.
        origin={
         "qualification/cre_jfl_r15/README.md":"README.md",
         "qualification/cre_jfl_r15/hilbeacon/main.go":"src/main.go",
         "qualification/cre_jfl_r15/hilbeacon/main_test.go":"src/main_test.go",
         "qualification/cre_jfl_r15/make_pxe_stage.py":"scripts/make_pxe_stage.py",
         "qualification/cre_jfl_r15/provision_stock_root.py":"scripts/provision_stock_root.py",
         "qualification/cre_jfl_r12/readonly_hil.py":"scripts/readonly_hil.py"
        }
        for current,original in origin.items():
            if files[current]!=baseline[original]:
                raise ValueError("Original R15 baseline source changed: "+current)
        if (b"def watch(args):" not in files["qualification/cre_jfl_r18/watch_once.py"]
            or b"StrictHostKeyChecking=yes" not in files["qualification/cre_jfl_r16/pinned_ssh.py"]
            or b"guestmount" not in files["qualification/cre_jfl_r17/stock_sd_factory.py"]):
            raise ValueError("One of three local-only prerequisites missing")
        if any(key in name.lower() for name in files for key in
               ("enrollment.key","id_ed25519","ssh_host_ed25519_key",".img",".bin.firmware")):
            raise ValueError("Private key or vendor stock image in archive")
        if any((b"BEGIN " + b"OPENSSH PRIVATE KEY") in body or (b"-----BEGIN " + b"PRIVATE KEY") in body
               for body in files.values()):
            raise ValueError("Private key content in public archive")
        files["README-START-HERE.md"]=GUIDE.encode()
        manifest={
           "schema":SCHEMA,"status":"PUBLIC_LOCAL_ONLY_TOOLS",
           "base_qualified_r15_raw_sha256":OLD_SHA,
           "files":{name:{"sha256":sha(data),"bytes":len(data)}
                    for name,data in sorted(files.items())},
           "physical_jetson":False,"local_stock_SD_image_required":True,
           "stock_sd_image_acquired_here":False,
           "ssh_network_tested":False,"recovery_verified":False,
           "bootloader_pxe_automatically_activated":False,
           "remote_flash_or_shell":False,
           "gpt_app_source_module_included":True,
           "private_local_uart_source_included":True,
           "actual_nvidia_stock_gpt_tested":False,
           "physical_serial_device_tested":False,
           "license":"original MIT/other file-by-file licenses; no NVIDIA stock payload"
        }
        files["MANIFEST-R21.json"]=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
        raw=archive(files)
        if archive(files)!=raw:
            raise ValueError("Kit assembly not reproducible")
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tf:
            if sorted(tf.getnames())!=sorted(files):
                raise ValueError("Kit readback absent member")
            for name,blob in files.items():
                if tf.extractfile(name).read()!=blob:
                    raise ValueError("Kit readback member mismatch: "+name)
        (a.out/OUT_NAME).write_bytes(raw)
        verdict.update({"pass":True,"fidelity":"PUBLIC_OPEN_SOURCE_BOOTSTRAP_TOOLS_NOT_REAL_STOCK_IMAGE",
            "unified_kit_sha256":sha(raw),"unified_kit_size_bytes":len(raw),
            "file_count":len(files),"reproducible_double_assembly":True,
            "r15_source_identity_preserved":True,
            "real_ssh_sensors_untested":True,
            "original_r15_artifact_identity":OLD_SHA,
            "local_only_next_stage":"Owner stock Nano GPT + private keys + inspected APP and per-card boots + recovery"})
    except Exception as e:
        verdict["error"]=str(e)
    (a.out/"verdict.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:verdict.get(k) for k in (
        "pass","unified_kit_sha256","unified_kit_size_bytes",
        "file_count","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
