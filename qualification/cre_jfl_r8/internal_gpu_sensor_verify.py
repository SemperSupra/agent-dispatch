#!/usr/bin/env python3
"""Cross-check internal Tegra GPU model telemetry against external QTest witness.

Uses exact public GPL source and actual existing MAF offline adoption CLI.
Produces an unapproved content-manifest identity for the *instrumented* binary.
Does not publish emulator bytes/OCI or conflate model logs with hardware truth.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

QEMU_UPSTREAM="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
FOUND_PIN="6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6"
LOGICAL="runtime/qemu/tegrax1/cre-internal-gpu-sensors-r8"
PARENT_DIGEST="sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"

def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for c in iter(lambda:f.read(1048576),b""):h.update(c)
    return h.hexdigest()
def command(args):
    p=subprocess.run(args,text=True,capture_output=True,timeout=75)
    if p.returncode:
        raise RuntimeError("Command failed: "+str(args)+" "+p.stderr[-1300:])
    return p.stdout.strip()
def doc(path):
    return json.loads(Path(path).read_text())
def markers(path,run):
    data=Path(path).read_text(errors="replace")
    observations=[]
    for index,line in enumerate(data.splitlines()):
        if "CRE_ACCEL_SENSOR " not in line:continue
        record={"session":run,"producer":"qemu-device-source","line":index+1}
        fields=line.split("CRE_ACCEL_SENSOR ",1)[1].split()
        for tok in fields:
            if "=" in tok:
                key,val=tok.split("=",1)
                record[key]=val
        observations.append(record)
    if len(observations)<2:
        raise RuntimeError("No independently instrumented device events in "+str(path))
    if len(observations)>300:
        raise RuntimeError("Sensor event budget exceeded")
    return observations

def qualify_internal(dma,host):
    methods=[e for e in dma if e.get("kind")=="gpu_method" and e.get("id")=="0x6c0"]
    translated=[e for e in dma if e.get("kind")=="gmmu"
                and e.get("va")=="0x4000" and e.get("pa")=="0x80007000"
                and e.get("status")=="0"]
    dma_effect=[e for e in dma if e.get("kind")=="dma"
                and e.get("gpuva")=="0x4000" and e.get("pa")=="0x80007000"
                and e.get("bytes")=="4" and e.get("status")=="0"]
    host_method=[e for e in host if e.get("kind")=="gpu_method" and e.get("id")=="0xb2"]
    host_request=[e for e in host if e.get("kind")=="syncpt_request" and e.get("id")=="1"]
    checks={
        "dma_gpu_method_once":len(methods)==1,
        "dma_gmmu_translation_observed":len(translated)>=1,
        "dma_guest_memory_write_observed":len(dma_effect)>=1,
        "host1x_gpu_method_once":len(host_method)==1,
        "host1x_syncpoint_request_once":len(host_request)==1,
    }
    if not all(checks.values()):
        raise RuntimeError("Internal sensor discrepancy: "+json.dumps(checks))
    if not (methods[0]["line"]<dma_effect[0]["line"] and
            host_method[0]["line"]<host_request[0]["line"]):
        raise RuntimeError("Internal source event ordering invalid")
    return checks

def foundry_identity(binfile,foundry,workcell_revision,out):
    if command(["git","-C",str(foundry),"rev-parse","HEAD"])!=FOUND_PIN:
        raise RuntimeError("Unpinned Model Artifact Foundry CLI")
    if len(workcell_revision)!=40 or not re.fullmatch(r"[0-9a-f]{40}",workcell_revision):
        raise RuntimeError("Effective patched-source revision not exact commit")
    adopter=foundry/"tools/adopt_local_artifact.py"
    if not adopter.is_file():
        raise RuntimeError("Actual official MAF offline adopter unavailable")
    binary_sha=sha(binfile);size=binfile.stat().st_size
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        payload=root/"candidate";payload.mkdir()
        stored=payload/"tegra-qemu-system-aarch64"
        shutil.copyfile(binfile,stored)
        statement={
            "schema_version":1,"logical_id":LOGICAL,
            "source":{"provider":"https","repository":"SemperSupra/agent-dispatch"},
            "access":{"mode":"restricted","provider_account_required":False,
                      "terms_acceptance_required":False,"token_required":False,
                      "dependent_acceptance":[],
                      "public_evidence_refs":["https://github.com/yellows8/tegra_qemu/blob/tegra/LICENSE"]},
            "license_observation":{"observed_spdx_id":None,
                                   "evidence_refs":["https://github.com/yellows8/tegra_qemu/blob/tegra/LICENSE"]},
            "acquisition_policy":{"mode":"consumer-authenticated-local",
                   "public_harvest":False,"public_redistribution":False,
                   "public_package_publication":False},
            "local_identity":{"require_exact_upstream_revision":True,
                              "digest_kind":"content-manifest","hash_algorithm":"sha256"}
        }
        decl=root/"declaration.json"
        decl.write_text(json.dumps(statement,indent=2)+"\n")
        first,second=root/"adopt1.json",root/"adopt2.json"
        args=["python3",str(adopter),"--declaration",str(decl),
              "--directory",str(payload),"--source-revision",workcell_revision]
        command(args+["--output",str(first)])
        command(args+["--output",str(second)])
        if first.read_bytes()!=second.read_bytes():
            raise RuntimeError("MAF canonical adoption failed deterministic repeat")
        record=doc(first)
        identity=record.get("artifact_identity")
        if not isinstance(identity,dict) or identity.get("kind")!="content-manifest":
            raise RuntimeError("Wrong MAF kind")
        digest=identity.get("digest","")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}",digest):
            raise RuntimeError("Invalid MAF immutable digest")
        if record.get("files")!=[{"path":"tegra-qemu-system-aarch64",
                                  "size_bytes":size,"sha256":binary_sha}]:
            raise RuntimeError("Foundry canonical file inventory mismatch")
        if record.get("upstream")!={"provider":"https","repository":"SemperSupra/agent-dispatch",
                                    "exact_revision":workcell_revision}:
            raise RuntimeError("Incorrect adopted effective source revision")
        if record.get("redistribution",{}).get("public_publish_allowed") is not False:
            raise RuntimeError("Foundry purportedly approved public publication")
        (out/"foundry-content-adoption.json").write_bytes(first.read_bytes())
        return {"authority":"SemperSupra/model-artifact-foundry",
                "logical_id":LOGICAL,"identity_kind":"content-manifest",
                "canonical_digest":digest,"raw_binary_sha256":binary_sha,
                "binary_bytes":size,"effective_source_revision":workcell_revision,
                "foundry_cli_revision":FOUND_PIN,
                "derived_from_known_qualified_source":{"upstream":QEMU_UPSTREAM,
                     "parent_maf_content_manifest":PARENT_DIGEST},
                "verified_local_candidate":True,"approved":False,
                "production_selected":False,"oci_published":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("source","dma","host1x","qemu","foundry","out"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--effective-source-revision",required=True)
    a=p.parse_args()
    out=Path(a.out);out.mkdir(exist_ok=True,parents=True)
    src=doc(Path(a.source)/"instrumentation-source-verdict.json")
    if (src.get("pass") is not True or
        src.get("donor_commit")!=QEMU_UPSTREAM or
        set(src.get("sensor_kinds",[]))!={"gmmu","dma","gpu_method","syncpt_request"}):
        raise RuntimeError("Source instrumentation provenance not accepted")
    dma_verdict=doc(Path(a.dma)/"verdict.json")
    host_verdict=doc(Path(a.host1x)/"verdict.json")
    if not (dma_verdict.get("pass") is True and host_verdict.get("pass") is True):
        raise RuntimeError("Native QTest source fixtures not accepted")
    module_path=Path("qualification/cre_jfl_r8/accelerator_vantage_reduce.py")
    spec=importlib.util.spec_from_file_location("cre_vantage",module_path)
    reducer=importlib.util.module_from_spec(spec);spec.loader.exec_module(reducer)
    # Use only the independent external source-trace checker here, not its
    # original different MAF/binary binding.
    dtrace=doc(Path(a.dma)/"qtest-transcript.json")
    htrace=doc(Path(a.host1x)/"qtest-gpfifo-trace.json")
    de,he,di,hi=reducer.corroborate(dma_verdict,host_verdict,dtrace,htrace)
    internal_dma=markers(Path(a.dma)/"gpu-gpfifo-errors.txt","gpu-dma")
    internal_host=markers(Path(a.host1x)/"gpu-guest-errors.log","gpu-host1x")
    checks=qualify_internal(internal_dma,internal_host)
    # Independent negative sensors: delete key internal evidence and reject.
    for category,session in (("dma",internal_dma),("syncpt_request",internal_host)):
        reduced=[e for e in session if e.get("kind")!=category]
        try:
            if category=="dma":qualify_internal(reduced,internal_host)
            else:qualify_internal(internal_dma,reduced)
        except RuntimeError:pass
        else:raise RuntimeError("Missing internal sensor event was accepted")
    artifact=foundry_identity(Path(a.qemu),Path(a.foundry),a.effective_source_revision,out)
    all_events=[]
    for session,events in (("gpu-dma",internal_dma),("gpu-host1x",internal_host)):
        for event in events:
            all_events.append({
                "schema":"cre.accelerator.device-internal-vantage/1",
                "emitter":"instrumented-open-source-tegra-qemu",
                "interpretation":"virtual-device-internal-telemetry",
                "maf_content_manifest":artifact["canonical_digest"],
                **event
            })
    with (out/"device-internal-events.ndjson").open("w") as fp:
        for event in all_events:fp.write(json.dumps(event,sort_keys=True)+"\n")
    verdict={
        "schema":"cre.accelerator.device-internal-concordance/1",
        "pass":True,"fidelity":"F2_DEVICE_INTERNAL_LOG_AND_EXTERNAL_QTEST_CONCORDANCE",
        "foundry_artifact":artifact,
        "donor_source_revision":QEMU_UPSTREAM,
        "instrumented_gpu_source_sha256":src["instrumented_source_sha256"],
        "source_license":"GPL QEMU donor; confirm per-file attribution before distribution",
        "internal_trace_kinds":src["sensor_kinds"],
        "internal_event_count":len(all_events),
        "external_qtest_event_count":len(de)+len(he),
        "dma_external_ordered_testbench_steps":di,
        "host1x_external_ordered_testbench_steps":hi,
        "internal_independent_checks":checks,
        "negative_missing_dma_internal_event_rejected":True,
        "negative_missing_syncpoint_internal_event_rejected":True,
        "nvidia_original_firmware_executed":False,
        "physical_jetson_observed":False,
        "shader_isa_executed":False,
        "physical_hardware_timing_correlated":False,
        "two_independent_qemu_sessions":True,
        "note":"QEMU source-internal instrumentation corroborated by external QTest memory/syncpoint readback. Source log is emulator-reported, not independent silicon truth. MAF candidate created by actual official offline adopter, not approved OCI."
    }
    (out/"internal-vantage-verdict.json").write_text(json.dumps(verdict,indent=2)+"\n")
    (out/"README.md").write_text(
      "# CRE internal GPU sensor and external QTest cross-vantage\\n\\n"
      "Actual GPL Tegra-QEMU source instrumentation: GPU method, GMMU, DMA and syncpoint request.\\n"
      "External host readback independently confirms modeled RAM 0xBEEFCAFE and host1x count 1.\\n"
      "New artifact tracked using actual Model Artifact Foundry offline CLI as a local content-manifest CANDIDATE.\\n"
      "No vendor firmware, physical hardware, shader execution or publication.\\n")
    print(json.dumps({
        "pass":True,"internal_events":len(all_events),
        "external_events":len(de)+len(he),
        "dma_and_host1x_checks":checks,
        "maf_candidate_digest":artifact["canonical_digest"],
        "maf_approval":"NOT_APPROVED",
        "fidelity":verdict["fidelity"]},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("INTERNAL_ACCELERATOR_SENSOR_UNQUALIFIED: "+str(e),file=sys.stderr)
        raise
