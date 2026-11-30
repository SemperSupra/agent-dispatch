#!/usr/bin/env python3
"""JFL R12 board liberation/replacement-readiness over ACTUAL verified R7 receipts.

Public GPL U-Boot binaries, source donor manifest and METADATA-ONLY NVIDIA
firmware index are read. Never acquire/reverse proprietary firmware bytes.
Human Markdown and machine JSON derive from the same admitted source receipts.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

UBOOT_COMMIT="5508406582f6f7120dce0c4b3059819a41788db2"
FIRMWARE_COMMIT="bdeb9f0f93f18d10b281217e66e81838527ce55a"
LINUX_COMMIT="adc218676eef25575469234709c2d87185ca223a"
EDK2_COMMIT="cb638768ec174bb2041f87569409c53e4af4292e"
PINNED_BIN={
 "tx1":"c6311629f69be276f1d9d6194ef3745463fa9acff07037e7faa55068208b95d4",
 "nano":"ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1",
 "tx2":"6e25ca482d59657ee060c11442189be81bbe48d688fa87cd6c7a25dfa9d09fa8"
}
BOARD=[
 ("nano-b01","tegra210","nano","p3450-0000_defconfig"),
 ("nano-a02","tegra210","nano","p3450-0000_defconfig"),
 ("tx1","tegra210","tx1","p2371-2180_defconfig"),
 ("tx2","tegra186","tx2","p2771-0000-500_defconfig"),
 ("agx-xavier","tegra194",None,None)
]
GHA_UBOOT=46336724282
GHA_FIRMWARE=46337030060
GHA_EDK2=46336928589
UNKNOWN="UNKNOWN_NOT_MEASURED"
NO="NOT_ESTABLISHED"
VALID_KINDS={"SOURCE_BUILD_VERIFIED","SOURCE_ONLY","SOURCE_DONOR_ONLY",
             "RESTRICTED_METADATA_ONLY","IMMUTABLE_ROM_SOURCE_UNKNOWN",
             "NOT_ESTABLISHED"}

def hashfile(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            h.update(block)
    return h.hexdigest()

def one(root,name):
    matches=[p for p in Path(root).rglob(name) if p.is_file()]
    if len(matches)!=1:
        raise ValueError("Expected exact one admitted "+name+"; got "+str(len(matches)))
    return matches[0]

def load(root,name):
    return json.loads(one(root,name).read_text())

def read_uboot(root,board,record=None):
    manifest=record if record is not None else load(root,"verdict.json")
    expected=PINNED_BIN[board]
    if manifest.get("schema")!="cre.jfl.open-source-jetson-uboot-build/1":
        raise ValueError("U-Boot build receipt schema mismatch")
    if manifest.get("source_commit")!=UBOOT_COMMIT or manifest.get("board_family")!=board:
        raise ValueError("U-Boot build source/board substituted")
    if manifest.get("source_repository")!="u-boot/u-boot":
        raise ValueError("Unexpected U-Boot source provider")
    if manifest.get("defconfig")!={
        "tx1":"p2371-2180_defconfig",
        "nano":"p3450-0000_defconfig",
        "tx2":"p2771-0000-500_defconfig"}[board]:
        raise ValueError("Wrong U-Boot source defconfig")
    if manifest.get("source_built_firmware") is not True or manifest.get("source_available") is not True:
        raise ValueError("Source-build absent")
    if manifest.get("physical_jetson_boot_qualified") is not False:
        raise ValueError("Fabricated physical U-Boot loadability")
    if manifest.get("original_nvidia_boot_firmware_recovered") is not False:
        raise ValueError("Fabricated original NVIDIA firmware recovery")
    files=manifest.get("files",{})
    for name in ("u-boot.bin","u-boot.elf","build.config","target_defconfig","COPYING"):
        if name not in files:
            raise ValueError("Missing expected source/ELF/rights file "+name)
        path=one(root,name)
        if hashfile(path)!=files[name].get("sha256") or path.stat().st_size!=files[name].get("bytes"):
            raise ValueError("Actual built GPL bytes contradict manifest at "+name)
    if hashfile(one(root,"u-boot.bin"))!=expected:
        raise ValueError("GPL bootloader expected SHA pin rejected")
    if manifest.get("elf_machine")!="AArch64" or manifest.get("elf_class")!="ELF64":
        raise ValueError("Bootloader ISA mismatch")
    return {"board_source":board,"source_commit":UBOOT_COMMIT,
            "raw_sha256":expected,"elf_sha256":files["u-boot.elf"]["sha256"],
            "verified_source_build":True,"physical_loadability":UNKNOWN,
            "artifact_run":GHA_UBOOT}

def read_firmware(root,record=None):
    r=record if record is not None else load(root,"firmware-metadata.json")
    if r.get("schema")!="cre.jfl.license-restricted-firmware-metadata/1" or not r.get("pass"):
        raise ValueError("Restricted firmware metadata receipt missing")
    if r.get("firmware_commit")!=FIRMWARE_COMMIT or r.get("source_linux_commit")!=LINUX_COMMIT:
        raise ValueError("Firmware/driver source identity substituted")
    if r.get("rights_decision")!="METADATA_ONLY_NO_BINARY_DOWNLOAD_OR_DISASSEMBLY":
        raise ValueError("Restricted firmware rights decision altered")
    if r.get("license_no_reverse_engineering") is not True or r.get("license_no_translation") is not True:
        raise ValueError("Vendor license veto absent")
    if r.get("binary_bytes_fetched") is not False or r.get("firmware_executed") is not False:
        raise ValueError("Vendor firmware was touched: public-safe violation")
    entries=r.get("binary_object_metadata",[])
    if len(entries)!=15:
        raise ValueError("Expected three SoCs x five metadata-only firmware engines")
    groups={}
    for e in entries:
        if e.get("soc") not in ("tegra210","tegra186","tegra194") or e.get("engine") not in ("xusb","vic","nvdec","nvenc","nvjpg"):
            raise ValueError("Unexpected hardware/firmware pair")
        if e.get("downloaded_binary") is not False or e.get("binary_disassembly_executed") is not False or e.get("license_status")!="RESTRICTED_REVERSE_ENGINEERING":
            raise ValueError("Vendor firmware rights boundary violated")
        if not isinstance(e.get("git_blob_oid"),str) or len(e["git_blob_oid"])!=40:
            raise ValueError("No verified upstream object identity")
        if not e.get("upstream_path","").startswith("nvidia/"+e["soc"]+"/"):
            raise ValueError("Invalid SoC firmware path")
        groups.setdefault(e["soc"],set()).add(e["engine"])
    if any(len(groups.get(s,set()))!=5 for s in ("tegra210","tegra186","tegra194")):
        raise ValueError("Missing restricted firmware source category")
    drivers=r.get("source_drivers",{})
    if set(drivers)!={"nvdec","vic","xusb","bpmp"}:
        raise ValueError("GPL driver sample absent")
    for x in drivers.values():
        if x.get("source_revision")!=LINUX_COMMIT or x.get("driver_source_available") is not True:
            raise ValueError("GPL Linux source donor incomplete")
    return {"firmware_commit":FIRMWARE_COMMIT,"linux_source_commit":LINUX_COMMIT,
            "rights":"METADATA_ONLY_RESTRICTED","engines_by_soc":{k:sorted(v) for k,v in groups.items()},
            "sampled_gpl_drivers":sorted(drivers),"artifact_run":GHA_FIRMWARE}

def read_edk2(root,record=None):
    r=record if record is not None else load(root,"donor-source-manifest.json")
    if r.get("schema")!="cre.jfl.open-firmware-source-donors/1" or not r.get("pass"):
        raise ValueError("No EDK2 source-donor receipt")
    if r.get("source_repository")!="NVIDIA/edk2-nvidia" or r.get("source_revision")!=EDK2_COMMIT:
        raise ValueError("Source EDK2 revision mismatch")
    if r.get("root_license")!="BSD-2-Clause-Patent" or r.get("functional_reuse_verified") is not False:
        raise ValueError("EDK2 rights or portability misrepresented")
    if r.get("source_boot_hardware_verified") is not False:
        raise ValueError("EDK2 actual physical boot spoofed")
    if not r.get("sample_source_hashes"):
        raise ValueError("Empty source evidence")
    return {"source_revision":EDK2_COMMIT,"rights":"BSD-2-Clause-Patent_PER_FILE_REVIEW_REQUIRED",
            "actual_xavier_boot":UNKNOWN,"artifact_run":GHA_EDK2}

def row(part,source_truth,source_ref,rights,dependency,board_id):
    if source_truth not in VALID_KINDS:
        raise ValueError("Unrecognized evidence category")
    # No source-only evidence permits a real-device qualification claim.
    return {"board":board_id,"component":part,"evidence_category":source_truth,
            "source_reference":source_ref,"rights":rights,"next_dependency":dependency,
            "modifiable_source":source_truth in ("SOURCE_BUILD_VERIFIED","SOURCE_ONLY","SOURCE_DONOR_ONLY"),
            "reproducible_source_build":source_truth=="SOURCE_BUILD_VERIFIED",
            "boot_chain_loadable":UNKNOWN,"actual_board_tested":UNKNOWN,
            "rollback_proven":UNKNOWN}

def build_matrix(uboot,firmware,edk2):
    boards=[]
    for name,soc,build,config in BOARD:
        cells=[]
        cells.append(row("immutable_mask_rom","IMMUTABLE_ROM_SOURCE_UNKNOWN",
               "owner physical read-only inventory pending","NOT_EVALUATED",
               "Record ROM boundary and secure-boot chain read-only",name))
        cells.append(row("early_signed_boot_and_bpmp","NOT_ESTABLISHED",
               "upstream public metadata and GPL driver source; original stage UNKNOWN",
               "RIGHTS_AND_DEVICE_TRUST_UNKNOWN",
               "Document actual signed stages and permitted source replacements",name))
        if build:
            b=uboot[build]
            cells.append(row("u-boot","SOURCE_BUILD_VERIFIED",
               "u-boot/u-boot@"+b["source_commit"]+" "+b["raw_sha256"],
               "GPL_PER_FILE_CHECK", "Identify actual board boot handoff / safe loadability",name))
        else:
            cells.append(row("edk2_uefi_source","SOURCE_DONOR_ONLY",
               "NVIDIA/edk2-nvidia@"+edk2["source_revision"],
               "BSD_2_CLAUSE_PATENT_PER_FILE_CHECK",
               "Build for exact AGX Xavier firmware release and test boot chain",name))
        cells.append(row("linux_kernel_and_dtb","SOURCE_ONLY",
               "torvalds/linux@"+LINUX_COMMIT,
               "GPL_PER_FILE_CHECK",
               "Reproducible target board kernel/DTB build + boot admission",name))
        cells.append(row("linux_driver_samples","SOURCE_ONLY",
               "nvdec/vic/xusb/bpmp source @"+LINUX_COMMIT,
               "GPL_PER_FILE_CHECK",
               "Build target-specific driver and probe actual device",name))
        for engine in firmware["engines_by_soc"][soc]:
            cells.append(row(engine+"_vendor_firmware","RESTRICTED_METADATA_ONLY",
               "linux-firmware@"+FIRMWARE_COMMIT+" nvidia/"+soc,
               "RESTRICTED_BINARY_NOT_ACQUIRED",
               "Rights-gated source replacement / admitted device test",name))
        cells.append(row("rootfs_userspace_updates","NOT_ESTABLISHED",
               "GPL/open-source userland selection proposed; exact image not built",
               "PER_PACKAGE_RIGHTS_UNKNOWN",
               "Build immutable/recoverable rootfs and verify actual board",name))
        boards.append({"board":name,"soc":soc,"build_config":config,
                       "live_hardware_identity":UNKNOWN,"physical_recovery":UNKNOWN,
                       "owner_boot_modification":UNKNOWN,
                       "components":cells})
    return boards

def negatives(uboot,firmware,edk2,paths):
    result={}
    def refuses(fn):
        try: fn()
        except (ValueError,RuntimeError): return True
        return False
    matrix=build_matrix(uboot,firmware,edk2)
    result["absent_owner_board_proof_does_not_promote"]=all(
        r["actual_board_tested"]==UNKNOWN and r["boot_chain_loadable"]==UNKNOWN
        for x in matrix for r in x["components"])
    result["wrong_board_source_refused"]=refuses(lambda:read_uboot(paths["nano"],"tx2"))
    fake_physical=load(paths["nano"],"verdict.json")
    fake_physical["physical_jetson_boot_qualified"]=True
    result["forged_physical_boot_refused"]=refuses(
        lambda:read_uboot(paths["nano"],"nano",fake_physical))
    fake_vendor=load(paths["firmware"],"firmware-metadata.json")
    fake_vendor["binary_bytes_fetched"]=True
    result["restricted_binary_claim_refused"]=refuses(
        lambda:read_firmware(paths["firmware"],fake_vendor))
    fake_edk2=load(paths["edk2"],"donor-source-manifest.json")
    fake_edk2["source_boot_hardware_verified"]=True
    result["edk2_source_does_not_prove_hardware"]=refuses(
        lambda:read_edk2(paths["edk2"],fake_edk2))
    if not all(result.values()):
        raise RuntimeError("Negative qualification failed "+repr(result))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    paths={k:args.input/k for k in ("tx1","nano","tx2")}
    paths["firmware"]=args.input/"firmware"
    paths["edk2"]=args.input/"edk2"
    args.output.mkdir(parents=True,exist_ok=True)
    result={"schema":"cre.jfl.board-liberation-readiness/1","pass":False,
            "evidence_level":"F0_VERIFIED_SOURCE_BUILD_AND_RIGHTS_METADATA",
            "physical_owned_board_observed":False,
            "any_firmware_replaced_on_real_hardware":False,
            "private_vendor_bytes_acquired":False,
            "image_production_approved":False,
            "source_build_reference_run":GHA_UBOOT}
    try:
        uboot={x:read_uboot(paths[x],x) for x in ("tx1","nano","tx2")}
        fw=read_firmware(paths["firmware"])
        edk2=read_edk2(paths["edk2"])
        matrix=build_matrix(uboot,fw,edk2)
        controls=negatives(uboot,fw,edk2,paths)
        result.update({"uboot":uboot,"firmware":fw,"edk2":edk2,
                       "boards":matrix,"board_count":len(matrix),
                       "rows":sum(len(b["components"]) for b in matrix),
                       "negative_controls":controls,"pass":True})
        lines=["# Jetson platform liberation gap: evidence-backed source matrix","",
               "Scope: **public GPL/open source or firmware-object METADATA ONLY**.",
               "No physical Jetson accessed, no flash/rollback qualified, no restricted payload acquired.","",
               "| Board | SoC | U-Boot/source path | Physical boot | Recovery |",
               "| --- | --- | --- | --- | --- |"]
        for b in matrix:
            boot=next(x for x in b["components"] if x["component"] in ("u-boot","edk2_uefi_source"))
            lines.append("| {} | {} | {} | UNKNOWN | UNKNOWN |".format(
                b["board"],b["soc"],boot["evidence_category"]))
        lines+=["","**MVP first gate:** read-only inventory of one actual Nano B01/A02,"+
                " stock backup, supported recovery mode and verified reversible boot plan."+
                " No write/flash/fuse operations before qualification.","",
                "U-Boot TX1/Nano/TX2: actual source-built ELF/BIN verified against pinned"+
                " source, but physical loadability UNKNOWN. EDK2 Xavier: source donor"+
                " verified, not source-built board firmware. GPL driver files: source only."+
                " NVIDIA XUSB/VIC/NVDEC/NVENC/NVJPG: metadata of 15 restricted binaries, no bytes.","",
                "Per-component JSON retains explicit source rights / build / physical / rollback gates.","",
                "Next local HIL read-only admission requires identified board and carrier,"+
                " stock firmware recovery evidence, current boot configuration,"+
                " isolated local storage for private traces, and operator review."+
                " Do not copy serials/keys/fuse contents to public runners.",""]
        (args.output/"readiness.md").write_text("\n".join(lines))
    except Exception as exc:
        result["error"]=str(exc)
    (args.output/"readiness.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({key:result.get(key) for key in
                      ("pass","board_count","rows","negative_controls","error")},indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
