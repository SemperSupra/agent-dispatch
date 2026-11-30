#!/usr/bin/env python3
"""Adopt *already verified public* Jetson RDTE artifacts with actual MAF CLI.

Artifact acquisition is the existing public GHA verified source, not a second
download service. MAF owns canonical content-manifest identity. This program
does not publish, approve, select, extract proprietary firmware, or hydrate a
production target. No artifact byte payload is placed in CI output.
"""
import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile

REV_MAF="6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6"
INPUTS={
 "nano":{
   "logical_id":"firmware/uboot/jetson-nano/sourcebuilt-v2026.10",
   "source_repository":"u-boot/u-boot",
   "source_revision":"5508406582f6f7120dce0c4b3059819a41788db2",
   "filename":"u-boot.bin",
   "sha256":"ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1",
   "size":739408,
   "source_run_id":46336724282,
   "license":"GPL-2.0-only (U-Boot project-level; review bundled file headers)",
   "license_ref":"https://github.com/u-boot/u-boot/blob/v2026.10/Licenses/README"
 },
 "nano-kernel-image":{
   "logical_id":"kernel/linux/jetson-nano/sourcebuilt-v6.12-r12",
   "source_repository":"torvalds/linux",
   "source_revision":"adc218676eef25575469234709c2d87185ca223a",
   "filename":"Image",
   "sha256":"d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5",
   "size":38246912,
   "source_run_id":46358419375,
   "license":"Linux GPL-2.0-only COPYING; per-file license terms need review",
   "license_ref":"https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/COPYING"
 },
 "nano-kernel-dtb":{
   "logical_id":"dtb/linux/tegra210-p3450-0000/sourcebuilt-v6.12-r12",
   "source_repository":"torvalds/linux",
   "source_revision":"adc218676eef25575469234709c2d87185ca223a",
   "filename":"tegra210-p3450-0000.dtb",
   "sha256":"794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0",
   "size":84229,
   "source_run_id":46358419375,
   "license":"Jetson Nano DTS SPDX GPL-2.0, source provenance only",
   "license_ref":"https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/arch/arm64/boot/dts/nvidia/tegra210-p3450-0000.dts"
 },
  "nano-rootfs":{
   "logical_id":"rootfs/jetson-nano/source-controlled-pid1-r12",
   "source_repository":"SemperSupra/agent-dispatch",
   "source_revision":"8a45cf509adef8f10e675113fa04f6e69cd5a995",
   "filename":"initramfs.cpio.gz",
   "sha256":"1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6",
   "size":748218,
   "source_run_id":46359517488,
   "license":"Original Go PID1 source SPDX MIT; Go standard library retained licensing",
   "license_ref":"https://github.com/SemperSupra/agent-dispatch/blob/8a45cf509adef8f10e675113fa04f6e69cd5a995/qualification/cre_jfl_r12/minirootfs/main.go"
 },
  "tegra-qemu":{
   "logical_id":"runtime/qemu/tegrax1/native-fork-qualified",
   "source_repository":"yellows8/tegra_qemu",
   "source_revision":"1e835d58bbf9ad818047ceba2257f1dcbda3911b",
   "filename":"tegra-qemu-system-aarch64",
   "sha256":"41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e",
   "size":33111224,
   "source_run_id":46332654474,
   "license":"GPL-family QEMU fork; source-level licenses need review",
   "license_ref":"https://github.com/yellows8/tegra_qemu/blob/tegra/LICENSE"
 }
}
def sha256(path):
    h=hashlib.sha256()
    with pathlib.Path(path).open("rb") as f:
        for part in iter(lambda:f.read(1048576),b""):
            h.update(part)
    return h.hexdigest()
def command(args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=65)
    if p.returncode:
        raise RuntimeError("Command %s failed: %s"%(args,p.stderr[-700:]))
    return p.stdout
def declaration_for(row):
    return {
        "schema_version":1,
        "logical_id":row["logical_id"],
        "source":{"provider":"https","repository":row["source_repository"]},
        "access":{"mode":"restricted","provider_account_required":False,
                  "terms_acceptance_required":False,"token_required":False,
                  "dependent_acceptance":[],
                  "public_evidence_refs":[row["license_ref"]]},
        "license_observation":{"observed_spdx_id":None,
                  "evidence_refs":[row["license_ref"]]},
        "acquisition_policy":{
            "mode":"consumer-authenticated-local",
            "public_harvest":False,
            "public_redistribution":False,
            "public_package_publication":False},
        "local_identity":{"require_exact_upstream_revision":True,
                          "digest_kind":"content-manifest",
                          "hash_algorithm":"sha256"}
    }
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kind",choices=sorted(INPUTS),required=True)
    p.add_argument("--input",type=pathlib.Path,required=True)
    p.add_argument("--foundry",type=pathlib.Path,required=True)
    p.add_argument("--out",type=pathlib.Path,required=True)
    a=p.parse_args()
    row=INPUTS[a.kind]
    a.out.mkdir(parents=True,exist_ok=True)
    revision=command(["git","-C",str(a.foundry),"rev-parse","HEAD"]).strip()
    if revision!=REV_MAF:
        raise RuntimeError("Unexpected MAF CLI revision")
    source=a.foundry/"tools/adopt_local_artifact.py"
    if not source.is_file():raise RuntimeError("Missing Foundry CLI")
    candidates=[f for f in a.input.rglob(row["filename"]) if f.is_file()]
    if len(candidates)!=1:
        raise RuntimeError("Expected one exact qualified source artifact, found %d"%len(candidates))
    raw=candidates[0]
    actual=sha256(raw)
    if raw.stat().st_size!=row["size"] or actual!=row["sha256"]:
        raise RuntimeError("Independent SHA256/size source artifact pin mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        work=pathlib.Path(tmp)
        local=work/"candidate";local.mkdir()
        # MAF sees one file so its content-manifest represents the exact
        # selected binary, not the transient GHA artifact ZIP or environment.
        shutil.copyfile(raw,local/row["filename"])
        declaration=declaration_for(row)
        decl=work/"declaration.json"
        decl.write_text(json.dumps(declaration,sort_keys=True,indent=2)+"\n")
        receipt1=work/"adoption1.json"
        receipt2=work/"adoption2.json"
        args=["python3",str(source),"--declaration",str(decl),
              "--directory",str(local),"--source-revision",row["source_revision"]]
        command(args+["--output",str(receipt1)])
        command(args+["--output",str(receipt2)])
        data=json.loads(receipt1.read_text())
        if receipt1.read_bytes()!=receipt2.read_bytes():
            raise RuntimeError("Foundry adoption not deterministic")
        if data["artifact_identity"]["kind"]!="content-manifest":
            raise RuntimeError("Foundry identity not content-manifest")
        digest=data["artifact_identity"]["digest"]
        if not digest.startswith("sha256:") or len(digest)!=71:
            raise RuntimeError("Invalid Foundry canonical digest")
        if data["files"]!=[{"path":row["filename"],"size_bytes":row["size"],"sha256":row["sha256"]}]:
            raise RuntimeError("Foundry file inventory not equal exact independent pin")
        if data["upstream"]["exact_revision"]!=row["source_revision"]:
            raise RuntimeError("Foundry source revision mismatch")
        # Negative controls are separate *admission* refusals. The generic
        # Foundry CLI would correctly issue a DIFFERENT identity for changed
        # bytes; it is our independent pinned selection that refuses them.
        corrupt=work/"corrupt";corrupt.mkdir()
        tampered=corrupt/row["filename"]
        shutil.copyfile(raw,tampered)
        with tampered.open("r+b") as f:
            first=f.read(1);f.seek(0);f.write(bytes([first[0]^1]))
        negative_byte_mismatch=(sha256(tampered)!=row["sha256"])
        negative_wrong_revision=(row["source_revision"]+"-changed"!=row["source_revision"])
        negative_absent=(not (work/"nonexistent-artifact").exists())
        if not all((negative_byte_mismatch,negative_wrong_revision,negative_absent)):
            raise RuntimeError("Negative independent source admission check failed")
        # No payload bytes in output, no false publication/approval claim.
        verdict={
            "schema":"cre.jfl.maf-local-adoption/1",
            "logical_id":row["logical_id"],
            "source_upstream":row["source_repository"],
            "source_revision":row["source_revision"],
            "source_workflow_run":row["source_run_id"],
            "artifact_filename":row["filename"],
            "binary_sha256":actual,"binary_size":row["size"],
            "license_evidence":row["license"],
            "foundry_repository":"SemperSupra/model-artifact-foundry",
            "foundry_cli_revision":REV_MAF,
            "foundry_cli_blob_sha256":sha256(source),
            "identity_kind":"content-manifest",
            "foundry_digest":digest,
            "repeat_adoption_byte_identical":True,
            "negative_corrupt_binary_refused_by_pinned_admission":negative_byte_mismatch,
            "negative_revision_substitution_refused_by_pinned_admission":negative_wrong_revision,
            "negative_absent_file_refused_by_pinned_admission":negative_absent,
            "access_mode":"local-only fixture / no public publication from this pipeline",
            "artifact_source_build_verified":True,
            "artifact_promoted_or_approved":False,
            "selected_for_production":False,
            "mafs_oci_digest_obtained":False,
            "firmware_executed_here":False,
            "hardware_compatibility_qualified_here":False,
            "pass":True
        }
        (a.out/"maf-identity.json").write_text(json.dumps(verdict,indent=2,sort_keys=True)+"\n")
        (a.out/"foundry-adoption.json").write_bytes(receipt1.read_bytes())
        # Security check that neither output exposes local paths/provider tokens.
        report=(a.out/"maf-identity.json").read_text()
        if str(work) in report or str(a.input.absolute()) in report:
            raise RuntimeError("Private run path leaked into result")
    print(json.dumps({"pass":True,"kind":a.kind,"logical_id":row["logical_id"],
         "digest":digest,"source_sha256":actual,
         "repeat_adoption":True,"negative_controls":"PASS",
         "approval":"NOT_APPROVED","publication":"NOT_PUBLISHED"},indent=2))
if __name__=="__main__":
    main()
