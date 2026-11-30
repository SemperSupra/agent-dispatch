#!/usr/bin/env python3
"""JFL R14 deterministic NON-FLASHABLE source evaluation component archive.

Only actual pinned GNU GPL Linux Nano kernel/DTB and original Go ARM64 initramfs
are included. Existing Model Artifact Foundry supplies three distinct unapproved
content-manifest identities. No physical Jetson, secure boot or rollback proof.
"""
import argparse
import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import sys

KERNEL_SOURCE="adc218676eef25575469234709c2d87185ca223a"
ROOTFS_SOURCE="8a45cf509adef8f10e675113fa04f6e69cd5a995"
ROOTFS_RUN=46359517488
KERNEL_RUN=46358419375
SYSTEM_BOOT_RUN=46361000880
EXPECTED={
 "Image":{
   "sha256":"d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5",
   "size":38246912,
   "foundry":"sha256:04f8a2abee6da7b8e3a55263bdcf7171a47aeef196b17e3918469bf21925311e",
   "source_revision":KERNEL_SOURCE,
   "role":"SOURCE_BUILT_LINUX_ARM64_KERNEL"
 },
 "tegra210-p3450-0000.dtb":{
   "sha256":"794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0",
   "size":84229,
   "foundry":"sha256:71aec1a66172855ef60d85240a6fc2f3e80289ea45abbee81717ec60b4a90610",
   "source_revision":KERNEL_SOURCE,
   "role":"SOURCE_BUILT_NANO_DEVICE_TREE_NOT_PHYSICAL_IDENTITY"
 },
 "initramfs.cpio.gz":{
   "sha256":"1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6",
   "size":748218,
   "foundry":"sha256:161fd7fcbce03f26d8de461e414bf9e548ac7db639f927b90eb5718212238d76",
   "source_revision":ROOTFS_SOURCE,
   "role":"ORIGINAL_STATIC_GO_ARM64_PID1_USERLAND"
 }
}
SCHEMA="cre.jfl.nano-source-evaluation-components/1"
MARKER="NOT_A_FLASHABLE_JETSON_IMAGE"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def only(root,filename):
    found=[p for p in Path(root).rglob(filename) if p.is_file()]
    if len(found)!=1:
        raise ValueError("Expected exactly one public source receipt/file named "+filename+
                         ", got "+str(len(found)))
    return found[0]

def get_json(root,filename):
    return json.loads(only(root,filename).read_text())

def check_payload(name,data,rec):
    expect=EXPECTED[name]
    if len(data)!=expect["size"] or digest(data)!=expect["sha256"]:
        raise ValueError("Actual source-built binary digest/size mismatch: "+name)
    record=rec.get("files",{}).get(name,{})
    if record.get("sha256")!=expect["sha256"] or record.get("size_bytes",record.get("size"))!=expect["size"]:
        raise ValueError("Original compiled source evidence disagree: "+name)
    return {"name":name,"raw_sha256":expect["sha256"],"size_bytes":expect["size"],
            "existing_maf_content_manifest":expect["foundry"],
            "source_revision":expect["source_revision"],"role":expect["role"],
            "physical_owner_jetson_verified":False}

def check_build_receipts(kernel,rootfs):
    if (kernel.get("schema")!="cre.jfl.owner-linux-source-built/1" or
        kernel.get("pass") is not True or
        kernel.get("source_commit")!=KERNEL_SOURCE or
        kernel.get("board")!="nano" or
        kernel.get("physical_jetson_boot") is not False or
        kernel.get("safe_flash_or_rollback_proven") is not False or
        kernel.get("original_nvidia_firmware_reconstructed") is not False):
        raise ValueError("No accepted GPL Nano kernel source/physical ceiling")
    if (rootfs.get("schema")!="cre.jfl.original-arm64-minirootfs/1" or
        rootfs.get("pass") is not True or
        rootfs.get("physical_jetson_booted") is not False or
        rootfs.get("nvidia_proprietary_binary_included") is not False or
        rootfs.get("safe_flash_or_recovery_verified") is not False):
        raise ValueError("No accepted original Go ARM64 source/physical ceiling")

def check_maf(record,adopt,name):
    expected=EXPECTED[name]
    if (record.get("schema")!="cre.jfl.maf-local-adoption/1" or
        record.get("pass") is not True or
        record.get("artifact_filename")!=name or
        record.get("binary_sha256")!=expected["sha256"] or
        record.get("binary_size")!=expected["size"] or
        record.get("source_revision")!=expected["source_revision"] or
        record.get("foundry_digest")!=expected["foundry"] or
        record.get("identity_kind")!="content-manifest" or
        record.get("artifact_promoted_or_approved") is not False or
        record.get("selected_for_production") is not False or
        record.get("mafs_oci_digest_obtained") is not False or
        record.get("repeat_adoption_byte_identical") is not True):
        raise ValueError("Foundry source candidate cannot be promoted as approved: "+name)
    if (adopt.get("artifact_identity")!={"kind":"content-manifest","digest":expected["foundry"]} or
        adopt.get("files")!=[{"path":name,"size_bytes":expected["size"],
                             "sha256":expected["sha256"]}] or
        adopt.get("upstream",{}).get("exact_revision")!=expected["source_revision"]):
        raise ValueError("Foundry canonical content manifest contradicts exact binary: "+name)

def bundle(items):
    stream=io.BytesIO()
    with gzip.GzipFile(fileobj=stream,mode="wb",filename="",mtime=0,compresslevel=6) as gz:
        with tarfile.open(fileobj=gz,mode="w",format=tarfile.USTAR_FORMAT) as tf:
            for filename,content in sorted(items.items()):
                if filename.startswith("/") or ".." in filename.split("/"):
                    raise ValueError("Unsafe bundle member")
                info=tarfile.TarInfo(filename)
                info.mode=0o644
                info.uid=info.gid=0
                info.uname=info.gname=""
                info.mtime=0
                info.size=len(content)
                tf.addfile(info,io.BytesIO(content))
    return stream.getvalue()

def negatives(kernel,rootfs,maf_kernel,maf_dtb,maf_rootfs,raw):
    controls={}
    def rejects(call):
        try:call()
        except (RuntimeError,ValueError):return True
        return False
    altered=bytearray(raw["initramfs.cpio.gz"])
    altered[0]^=0x01
    controls["changed_binary_bytes_rejected"]=rejects(lambda:check_payload(
        "initramfs.cpio.gz",bytes(altered),rootfs))
    forged=copy.deepcopy(kernel)
    forged["physical_jetson_boot"]=True
    controls["forged_physical_boot_refused"]=rejects(
        lambda:check_build_receipts(forged,rootfs))
    forged=copy.deepcopy(kernel)
    forged["board"]="agx-xavier"
    controls["wrong_board_kernel_refused"]=rejects(
        lambda:check_build_receipts(forged,rootfs))
    fake=copy.deepcopy(maf_kernel[0])
    fake["foundry_digest"]="sha256:"+"0"*64
    controls["wrong_foundry_identity_refused"]=rejects(
        lambda:check_maf(fake,maf_kernel[1],"Image"))
    fake=copy.deepcopy(maf_dtb[0])
    fake["artifact_promoted_or_approved"]=True
    controls["unapproved_dtb_cannot_be_silently_promoted"]=rejects(
        lambda:check_maf(fake,maf_dtb[1],"tegra210-p3450-0000.dtb"))
    fake=copy.deepcopy(maf_rootfs[1])
    fake["files"]=[]
    controls["missing_maf_rootfs_file_refused"]=rejects(
        lambda:check_maf(maf_rootfs[0],fake,"initramfs.cpio.gz"))
    if not all(controls.values()):
        raise RuntimeError("Source-evaluation negative admission failed "+str(controls))
    return controls

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("kernel","rootfs","maf-kernel-dtb","maf-rootfs","out"):
        parser.add_argument("--"+arg,type=Path,required=True)
    a=parser.parse_args()
    a.out.mkdir(exist_ok=True,parents=True)
    verdict={"schema":SCHEMA,"pass":False,"status":"UNQUALIFIED",
       "physically_flashable":False,"actual_nano_booted":False,
       "carrier_a02_or_b01_qualified":False,
       "signed_bootloadability_verified":False,
       "stock_backup_or_rollback_proven":False,
       "bsp_or_gpu_firmware_included":False,
       "vendor_proprietary_binary_included":False,
       "production_released":False,"canonical_maf_selector_changed":False}
    try:
        kernel=get_json(a.kernel,"verdict.json")
        rootfs=get_json(a.rootfs,"verdict.json")
        check_build_receipts(kernel,rootfs)
        src={
           "Image":only(a.kernel,"Image").read_bytes(),
           "tegra210-p3450-0000.dtb":only(a.kernel,"tegra210-p3450-0000.dtb").read_bytes(),
           "initramfs.cpio.gz":only(a.rootfs,"initramfs.cpio.gz").read_bytes()
        }
        evidence=[]
        for name,data in src.items():
            rec=kernel if name!="initramfs.cpio.gz" else rootfs
            evidence.append(check_payload(name,data,rec))
        maf={
           "Image":(get_json(a.maf_kernel_dtb/"kernel","maf-identity.json"),
                    get_json(a.maf_kernel_dtb/"kernel","foundry-adoption.json")),
           "tegra210-p3450-0000.dtb":(
                    get_json(a.maf_kernel_dtb/"dtb","maf-identity.json"),
                    get_json(a.maf_kernel_dtb/"dtb","foundry-adoption.json")),
           "initramfs.cpio.gz":(
                    get_json(a.maf_rootfs/"rootfs","maf-identity.json"),
                    get_json(a.maf_rootfs/"rootfs","foundry-adoption.json"))
        }
        for name,(identity,adopt) in maf.items():
            check_maf(identity,adopt,name)
        controls=negatives(kernel,rootfs,maf["Image"],maf["tegra210-p3450-0000.dtb"],maf["initramfs.cpio.gz"],src)
        manifest={
          "schema":SCHEMA,"status":"SOURCE_EVALUATION_COMPONENTS_ONLY",
          "marker":MARKER,
          "board_profile":"Nano p3450-0000 SOURCE only; carrier A02/B01 UNKNOWN",
          "sources":{"linux_git_commit":KERNEL_SOURCE,"original_go_source_commit":ROOTFS_SOURCE,
                     "kernel_public_run":KERNEL_RUN,
                     "rootfs_public_run":ROOTFS_RUN,
                     "generic_arm_virt_model_boot_run":SYSTEM_BOOT_RUN},
          "components":evidence,
          "physical_jetson_tested":False,
          "signed_nvidia_rom_mb1_bpmp_boot":False,
          "fully_bootable_jetson_image":False,
          "QEMU_virt_guest_PID1_qualified":True,
          "actual_nano_DTB_used_in_QEMU_virt":False,
          "supported_hardware_carrier_revision":"UNKNOWN",
          "stock_backup_and_rollback":"NOT_MEASURED",
          "liberation_scope":"SOURCE_AVAILABLE_COMPILED_AND_GENERIC_VIRT_SYSTEM_EXECUTED",
          "rights":"GPL kernel+Nano DTS, original MIT Go userland; review per-file licenses before redistribution",
          "no_vendor_firmware_or_secret":True
        }
        note=(
          "# JFL Nano source-evaluation component bundle\n\n"
          "THIS IS NOT A FLASHABLE JETSON IMAGE OR ACCEPTED BOOT CHAIN.\n"
          "Actual GNU GPL Linux arm64 Image, Nano source-built DTB and original Go PID1 initramfs.\n"
          "The source-built Linux+PID1 pair executed ONLY on QEMU generic ARM virt/PL011,\n"
          "which uses its own generated DTB and NOT the supplied Nano DTB.\n"
          "No NVIDIA BootROM/MB1/BPMP, GPU firmware, signed boot or recovery path is included.\n"
          "Actual board/carrier identity, licensing, boot loadability, backups and rollback\n"
          "must be independently qualified before any hardware write.\n"
          "Source and build receipts: public GitHub Actions runs "+str(KERNEL_RUN)+
          ", "+str(ROOTFS_RUN)+" and "+str(SYSTEM_BOOT_RUN)+".\n")
        packed={
         "Image":src["Image"],"tegra210-p3450-0000.dtb":src["tegra210-p3450-0000.dtb"],
         "initramfs.cpio.gz":src["initramfs.cpio.gz"],
         "COPYING-Linux":only(a.kernel,"COPYING").read_bytes(),
         "Nano-source.dts":only(a.kernel,"source.dts").read_bytes(),
         "README-NOT-FLASHABLE.txt":note.encode(),
         "manifest.json":(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
        }
        first=bundle(packed)
        if first!=bundle(packed):
            raise RuntimeError("Nondeterministic source-evaluation archive")
        # Double-check the archive's members and content boundaries.
        with tarfile.open(fileobj=io.BytesIO(first),mode="r:gz") as tf:
            names=sorted(tf.getnames())
            if names!=sorted(packed):
                raise RuntimeError("Staged archive member list changed")
            for item in names:
                obj=tf.extractfile(item)
                if obj is None or obj.read()!=packed[item]:
                    raise RuntimeError("Staged archive member source mismatch")
        (a.out/"jetson-nano-SOURCE-EVAL-NOT-FLASHABLE.tar.gz").write_bytes(first)
        (a.out/"manifest.json").write_bytes(packed["manifest.json"])
        verdict.update({"pass":True,"status":"STAGED_SOURCE_COMPONENTS_NOT_FLASHABLE",
           "source_component_count":len(evidence),"foundry_unapproved_custody_verified":True,
           "actual_source_compiled_arm64_linux":True,
           "actual_source_compiled_go_rootfs":True,
           "original_generic_arm_virt_PID1_qualified":True,
           "matched_source_inputs":evidence,
           "negative_controls":controls,"reproducible_double_assembly":True,
           "staging_archive":{"bytes":len(first),"sha256":digest(first)},
           "archive_members":sorted(packed)})
    except Exception as e:
        verdict["error"]=str(e)
    (a.out/"verdict.json").write_text(json.dumps(verdict,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:verdict.get(k) for k in ("pass","status","source_component_count",
         "staging_archive","negative_controls","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
