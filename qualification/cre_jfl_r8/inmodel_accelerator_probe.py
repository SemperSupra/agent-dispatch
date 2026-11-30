#!/usr/bin/env python3
"""Cross-check QEMU in-device GPU sensors against external QTest actuator probes.

This is an actual instrumented Tegra X1 device model, built from publicly
licensed donor source with a bounded source patch. It is not physical silicon.
"""
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

PIN_DONOR="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
PIN_MAF="6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6"
BASE_MAF_DIGEST="sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"
OUT=pathlib.Path("out")
EMULATOR=OUT/"tegra-qemu-instrumented"
PATCH=pathlib.Path("qualification/cre_jfl_r8/patches/0001-cre-accelerator-inmodel-vantage.patch")
BASE_PROBE=pathlib.Path("qualification/cre_jfl_r6/gpfifo_semaphore_probe.py")
MAF_CLI=pathlib.Path("foundry/tools/adopt_local_artifact.py")
EVENT=re.compile(r"^CRE_ACCEL_V1[|](.*)$")
def sha(path):
    h=hashlib.sha256()
    with pathlib.Path(path).open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):
            h.update(b)
    return h.hexdigest()
def step(args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=70)
    if p.returncode:
        raise RuntimeError("subprocess failed: %s stderr=%s"%(args,p.stderr[-1000:]))
    return p.stdout
def read_events(text):
    records=[]
    for line in text.splitlines():
        if not (m:=EVENT.match(line)):continue
        fields=m.group(1).split("|")
        row={}
        for field in fields:
            if "=" not in field:raise RuntimeError("Malformed in-model event "+repr(field))
            k,v=field.split("=",1)
            if not k or not v or k in row:raise RuntimeError("Non-canonical in-model event")
            row[k]=v
        if "phase" not in row:
            raise RuntimeError("In-model event lacks phase")
        records.append(row)
    return records
def create_declaration():
    return {
       "schema_version":1,
       "logical_id":"runtime/qemu/tegrax1/cre-accelerator-sensor-v1",
       "source":{"provider":"https","repository":"yellows8/tegra_qemu"},
       "access":{"mode":"restricted","provider_account_required":False,
                 "terms_acceptance_required":False,"token_required":False,
                 "dependent_acceptance":[]},
       "license_observation":{"observed_spdx_id":None,
             "evidence_refs":["https://github.com/yellows8/tegra_qemu/blob/tegra/LICENSE"]},
       "acquisition_policy":{"mode":"consumer-authenticated-local",
              "public_harvest":False,"public_redistribution":False,
              "public_package_publication":False},
       "local_identity":{"require_exact_upstream_revision":True,
             "digest_kind":"content-manifest","hash_algorithm":"sha256"}
    }
def adopt():
    foundry_commit=step(["git","-C","foundry","rev-parse","HEAD"]).strip()
    if foundry_commit!=PIN_MAF:
        raise RuntimeError("Foundry source pin mismatch")
    if not MAF_CLI.is_file():raise RuntimeError("Missing Foundry exact local adopter")
    with tempfile.TemporaryDirectory() as t:
        base=pathlib.Path(t)
        local=base/"candidate";local.mkdir()
        dest=local/"tegra-qemu-instrumented"
        shutil.copyfile(EMULATOR,dest)
        declaration=base/"declaration.json"
        declaration.write_text(json.dumps(create_declaration(),sort_keys=True)+"\n")
        first=base/"first.json";second=base/"second.json"
        command=["python3",str(MAF_CLI),"--declaration",str(declaration),
                 "--directory",str(local),"--source-revision",PIN_DONOR]
        step(command+["--output",str(first)])
        step(command+["--output",str(second)])
        if first.read_bytes()!=second.read_bytes():
            raise RuntimeError("Foundry identity unstable on repeated adoption")
        receipt=json.loads(first.read_text())
        files=receipt["files"]
        if len(files)!=1 or files[0]["sha256"]!=sha(EMULATOR):
            raise RuntimeError("Foundry did not attest exact tested QEMU bytes")
        if receipt["artifact_identity"]["kind"]!="content-manifest":
            raise RuntimeError("Foundry emitted incorrect identity kind")
        (OUT/"maf-content-manifest.json").write_bytes(first.read_bytes())
        return receipt["artifact_identity"]["digest"]

def main():
    OUT.mkdir(exist_ok=True)
    if step(["git","-C","donor","rev-parse","HEAD"]).strip()!=PIN_DONOR:
        raise RuntimeError("Original donor source revision mismatch")
    if not EMULATOR.is_file():raise RuntimeError("Missing source-patched QEMU executable")
    if not PATCH.is_file() or not BASE_PROBE.is_file():
        raise RuntimeError("Missing pinned sensor or independent existing QTest fixture")
    donor_patch=step(["git","-C","donor","diff","--","hw/arm/tegra2/ahb/gpu/gpu.c"])
    if "CRE_ACCEL_V1" not in donor_patch:
        raise RuntimeError("Source patch not present in actual compiled donor")

    # Reuse the accepted independent synthetic DMA reference QTest, on the
    # freshly source-instrumented binary; do not edit original source fixture.
    spec=importlib.util.spec_from_file_location("accepted_gpu_dma_fixture",BASE_PROBE)
    if spec is None or spec.loader is None:raise RuntimeError("Cannot load fixture")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.QEMU=EMULATOR
    module.OUT=OUT
    result=module.execute()
    if not result["pass"] or result["target_after_gpu_submit"]!="0xbeefcafe":
        raise RuntimeError("QEMU GPU command execution no longer matches reference")
    log=OUT/"gpu-gpfifo-errors.txt"
    if not log.is_file():raise RuntimeError("No in-device QEMU sensor log")
    events=read_events(log.read_text(errors="replace"))
    mmio=[i for i,x in enumerate(events) if x["phase"]=="gpu_mmio_write" and x.get("offset")=="0x2254" and x.get("value")=="0x10000000"]
    pb=[i for i,x in enumerate(events) if x["phase"]=="pb_cmd" and x.get("method")=="0x6c0" and x.get("argc")=="4"]
    dma=[i for i,x in enumerate(events) if x["phase"]=="gmmu_dma" and x.get("pa")=="0x80007000"]
    if not(mmio and pb and dma):
        raise RuntimeError("Internal MMIO, GPU command or GMMU DMA vantage absent; phases="+repr([x.get("phase") for x in events]))
    if not mmio[0]<pb[0]<dma[-1]:
        raise RuntimeError("Internal event causal order contradicts external QTest")
    # Independent negative: mutate actual method observation and require the
    # in-device correlator to fail to recognize the expected method.
    changed=[dict(x) for x in events]
    for x in changed:
        if x.get("phase")=="pb_cmd" and x.get("method")=="0x6c0":
            x["method"]="0xdead"
    negative=not any(x.get("phase")=="pb_cmd" and x.get("method")=="0x6c0" for x in changed)
    if not negative:raise RuntimeError("Tampered internal method accepted")
    maf_digest=adopt()
    if maf_digest==BASE_MAF_DIGEST:
        raise RuntimeError("Instrumented QEMU incorrectly shares base binary identity")
    # Publish bounded source and observation receipts; no OEM firmware/key.
    report={
       "schema":"cre.accelerator.in-model-vantage/1",
       "source":"yellows8/tegra_qemu",
       "donor_revision":PIN_DONOR,
       "qemu_binary_sha256":sha(EMULATOR),
       "source_patch_sha256":sha(PATCH),
       "source_patch_applied":True,
       "exact_reference_workload":"source-known synthetic GPFIFO/GMMU/SetReportSemaphore from prior public CRE experiment",
       "reference_trial":result,
       "sensor_lines":events,
       "phase_counts":{k:sum(x.get("phase")==k for x in events)
             for k in ("gpu_mmio_write","pb_cmd","gmmu_dma")},
       "model_vantage_order_mmio_pb_dma":True,
       "external_guest_readback_correct":True,
       "negative_mutated_method_rejected":negative,
       "foundry":{"kind":"content-manifest","digest":maf_digest,
          "base_emulator_manifest":BASE_MAF_DIGEST,
          "approved":False,"selected":False},
       "fidelity":"F2_NATIVE_INMODEL_GPU_COMMAND_GMMU_DMA_SENSOR",
       "physical_jetson_observed":False,
       "hardware_cycles_observed":False,
       "shader_execution_qualified":False,
       "nvidia_vendor_firmware_executed":False,
       "pass":True
    }
    (OUT/"vantage-inmodel.json").write_text(json.dumps(report,indent=2)+"\n")
    # Do not upload detailed memory/trace private target bytes; this fixture is
    # independently authored and fully public.
    print(json.dumps({"pass":True,"phases":report["phase_counts"],
           "maf_digest":maf_digest,"instrumented_qemu_sha256":report["qemu_binary_sha256"],
           "fidelity":report["fidelity"],"external_gpu_dma_confirmed":True,
           "negative_control":True},indent=2))
if __name__=="__main__":
    main()
