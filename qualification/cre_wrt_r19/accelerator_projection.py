#!/usr/bin/env python3
"""Compare source-bound accelerator vantages across proven QEMU GPU and CESA fixture.

Two real public executor receipts, two DIFFERENT virtual systems. The correlation
is about evidence representation and independently falsifiable observation, not
shared execution, silicon equivalence, physical operation or live CRE integration.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

GPU_MAF="sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"
CESA_MAF="sha256:5b9aae9bcfcf01a63155838c994d026bd12dc4e9e91cde5ed50b1331e1a5123e"
LINUX="adc218676eef25575469234709c2d87185ca223a"
EXPECTED_CESA=[("host-command","mmio_write",0x810,0x80),
               ("host-command","mmio_write",0x820,0x100),
               ("host-command","mmio_write",0x800,4),
               ("host-command","mmio_write",0x840,0x1000),
               ("accelerator-internal-fixture","tdma_copy",0,0),
               ("accelerator-internal-fixture","completion_bit",0xde20,0x80),
               ("guest-memory-observer","read32",0x100,0xBEEFCAFE),
               ("host-observer","mmio_read",0xde20,0x80)]

def load(path):
    return json.loads(Path(path).read_text())
def check_cesa(record,foundry):
    if record.get("verdict")!="PASS_SYNTHETIC_CESA_THREE_LAYER_OBSERVATORY_ONLY":
        raise ValueError("no admitted source-grounded CESA fixture")
    if (record.get("maf_identity")!=CESA_MAF or
        record.get("source_linux_revision")!=LINUX or
        record.get("actual_cesa_hardware_emulated") is not False or
        record.get("native_cre_runtime_connected") is not False or
        record.get("physical_hardware") is not False or
        record.get("claim_ceiling")!="SIMULATED_SOURCE_BOUND_MMIO_DMA_EVENT_CHAIN_ONLY"):
        raise ValueError("CESA evidence wrongly upgraded or wrong source identity")
    identity=foundry.get("artifact_identity",{})
    if (identity.get("kind")!="content-manifest" or
        identity.get("digest")!=CESA_MAF or
        foundry.get("upstream",{}).get("exact_revision")!=LINUX or
        len(foundry.get("files",[]))!=6 or
        foundry.get("redistribution",{}).get("public_publish_allowed") is not False):
        raise ValueError("CESA Foundry identity not bound to verified local source")
    events=record.get("events",[])
    if len(events)!=len(EXPECTED_CESA):
        raise ValueError("CESA event count not independently qualified")
    for i,(layer,operation,addr,value) in enumerate(EXPECTED_CESA):
        e=events[i]
        if (e.get("sequence")!=i+1 or e.get("artifact")!=CESA_MAF or
            e.get("layer")!=layer or e.get("operation")!=operation or
            e.get("address",0)!=addr or e.get("value",0)!=value):
            raise ValueError("CESA layer/event/command mismatch at ordinal "+str(i))
        if layer=="host-command" and e.get("outcome")!="ACCEPTED":
            raise ValueError("CESA host command not admitted")
        if layer.startswith("accelerator-internal") and e.get("outcome")!="SIMULATED":
            raise ValueError("CESA internal event reclassified")
        if layer in ("host-observer","guest-memory-observer") and e.get("outcome")!="OBSERVED":
            raise ValueError("CESA readback not qualified")
    if any(e["operation"]=="guest_memory_write" for e in events):
        raise ValueError("host testbench manufactured CESA external effect")
    tdma=events[4]
    if (tdma.get("src")!=0x80 or tdma.get("dst")!=0x100 or tdma.get("count")!=4 or
        record.get("observed_guest_value")!="0xbeefcafe"):
        raise ValueError("CESA source/target/length/result mismatch")
    return events

def check_gpu(verdict):
    if verdict.get("pass") is not True or verdict.get("fidelity")!="F2_TWO_DISTINCT_QTEST_GUEST_SESSIONS":
        raise ValueError("actual GPU QEMU-source evidence not accepted")
    artifact=verdict.get("artifact",{})
    if (artifact.get("kind")!="content-manifest" or artifact.get("digest")!=GPU_MAF or
        artifact.get("locally_verified") is not True or artifact.get("approved") is not False or
        artifact.get("oci_digest_obtained") is not False):
        raise ValueError("wrong GPU Foundry identity/publication claim")
    if (verdict.get("physical_jetson_observed") is not False or
        verdict.get("original_vendor_firmware_executed") is not False or
        verdict.get("same_virtual_machine_instance") is not False):
        raise ValueError("GPU physical/vendor/same session falsely promoted")
    for name in ("negative_tampered_memory_rejected","negative_missing_actuator_rejected",
                 "negative_direct_guest_ram_effect_rejected",
                 "negative_direct_host1x_syncpoint_effect_rejected",
                 "negative_direct_fifo_completion_rejected","negative_forged_qtest_ack_rejected",
                 "negative_wrong_maf_identity_rejected"):
        if verdict.get(name) is not True:
            raise ValueError("GPU provenance/forgery negative missing "+name)
    return artifact

def reducer_module():
    p=Path("qualification/cre_jfl_r8/accelerator_vantage_reduce.py")
    spec=importlib.util.spec_from_file_location("gpu_vantage_reducer",p)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def main():
    parser=argparse.ArgumentParser()
    for key in ("gpu","cesa","maf","out"):parser.add_argument("--"+key,required=True)
    args=parser.parse_args()
    output=Path(args.out);output.mkdir(parents=True,exist_ok=True)
    report={"schema":"cre.accelerator.portable-vantages/1",
            "claim_ceiling":"ACTUAL_QEMU_GPU_PLUS_SEPARATE_SYNTHETIC_CESA_EVIDENCE_PORTABILITY_ONLY",
            "cre_native_runtime_connected":False,
            "single_device_or_shared_execution":False,
            "physical_accelerator_hardware_executed":False,
            "maf_catalog_approved":False,
            "vantages":[],"verdict":"NOT_RUN"}
    try:
        gpu=Path(args.gpu)
        gv=load(gpu/"out/cross-vantage-verdict.json")
        gartifact=check_gpu(gv)
        dma=load(gpu/"dma/verdict.json")
        host=load(gpu/"host1x/verdict.json")
        dt=load(gpu/"dma/qtest-transcript.json")
        ht=load(gpu/"host1x/qtest-gpfifo-trace.json")
        reducer=reducer_module()
        de,he,di,hi=reducer.corroborate(dma,host,dt,ht)
        if len(de)<40 or len(he)<30 or len(di)!=8 or len(hi)!=8:
            raise ValueError("external QTest witness insufficient")
        cesa=load(Path(args.cesa)/"cesa-vantage.json")
        foundry=load(Path(args.maf)/"foundry-adoption.json")
        ce=check_cesa(cesa,foundry)
        # Independent counterexamples: tampered external GPU effect, tampered
        # CESA guest observation, and forbidden promotion to actual silicon.
        corrupted=copy.deepcopy(dt)
        candidates=[e for e in corrupted["events"] if e["command"]=="readl 0x80007000" and
                    "beefcafe" in e.get("response","").lower()]
        if len(candidates)!=1:raise RuntimeError("GPU memory witness oracle no longer unique")
        candidates[0]["response"]="OK 0x0000000000000000"
        try:reducer.corroborate(dma,host,corrupted,ht)
        except RuntimeError:pass
        else:raise RuntimeError("forged GPU readback accepted")
        altered=copy.deepcopy(cesa);altered["events"][6]["value"]=0
        try:check_cesa(altered,foundry)
        except ValueError:pass
        else:raise RuntimeError("forged CESA readback accepted")
        altered=copy.deepcopy(cesa);altered["actual_cesa_hardware_emulated"]=True
        try:check_cesa(altered,foundry)
        except ValueError:pass
        else:raise RuntimeError("CESA synthetic promoted to hardware result")
        # Independent source domains and exact immutable artifact identifiers.
        report["vantages"]=[
          {"name":"gpu.gpfifo_gmmu_dma","execution":"actual_native_qemu_software_model",
           "observers":["external_QTest_GPU_MMIO","external_QTest_guest_RAM"],
           "model_internal_gpu_microinstructions":False,
           "session":"gpu-dma","event_count":len(de),
           "maf_content_manifest":GPU_MAF,"modeled_effect":"guest_ram_0_to_0xbeefcafe",
           "physical_hardware":False},
          {"name":"gpu.host1x","execution":"actual_native_qemu_software_model",
           "observers":["external_QTest_GPU_MMIO","external_QTest_host1x_MMIO"],
           "model_internal_gpu_microinstructions":False,
           "session":"gpu-host1x","event_count":len(he),
           "maf_content_manifest":GPU_MAF,"modeled_effect":"syncpoint_0_to_1",
           "physical_hardware":False},
          {"name":"armada.cesa_tdma","execution":"single_process_synthetic_go_fixture",
           "observers":["host_mmio_fixture","synthetic_device_internal_log",
                        "in_process_guest_memory_readback"],
           "session":"wrt-cesa-synthetic","event_count":len(ce),
           "maf_content_manifest":CESA_MAF,
           "model_internal_gpu_microinstructions":False,
           "modeled_effect":"synthetic_copy_0xbeefcafe",
           "physical_hardware":False}
        ]
        report["negative_gpu_effect_forgery_rejected"]=True
        report["negative_cesa_effect_forgery_rejected"]=True
        report["negative_cesa_fidelity_promotion_rejected"]=True
        report["source_runs"]={"gpu_cross_vantage":46340322154,
                               "cesa_source_maf":46348190614,
                               "cesa_synthetic":46348495869}
        report["verdict"]="PASS_HETEROGENEOUS_ACCELERATOR_VANTAGE_PORTABILITY_ONLY"
    except Exception as exc:
        report["verdict"]="BLOCKED"
        report["error"]={"type":type(exc).__name__,"detail":str(exc)[:550]}
    (output/"portable-accelerator-vantages.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"verdict":report["verdict"],
                      "loci":[x["name"] for x in report["vantages"]],
                      "error":report.get("error")}))
    return 0 if report["verdict"]=="PASS_HETEROGENEOUS_ACCELERATOR_VANTAGE_PORTABILITY_ONLY" else 1

if __name__=="__main__":
    sys.exit(main())
