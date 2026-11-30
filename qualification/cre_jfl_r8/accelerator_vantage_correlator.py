#!/usr/bin/env python3
"""CRE accelerator external QTest vantage and independent causal-evidence critic.

QTest sensor read responses are distinguished from controlled actuator writes.
This work never claims to inspect GPU-internal cycles, NVIDIA original
firmware, physical silicon, shaders or rendering.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import re

QEMU_SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
MAF="sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"
DONOR="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
BAR1=0x57002254
PUT=0x5800008c
GET=0x58000088
DMA_TARGET=0x80007000
SYNCPT=0x50003084
READ=re.compile(r"^readl 0x([0-9a-fA-F]+)$")
WRITE=re.compile(r"^writel 0x([0-9a-fA-F]+) 0x([0-9a-fA-F]+)$")
REPLY=re.compile(r"^OK 0x([0-9a-fA-F]+)$")

def load(path):return json.loads(pathlib.Path(path).read_text())
def sha(path):return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
def plane(addr):
    if 0x80000000<=addr<0xc0000000:return "guest-memory"
    if 0x57000000<=addr<0x58000000:return "gpu-mmio"
    if 0x58000000<=addr<0x59000000:return "gpu-userd"
    if 0x50000000<=addr<0x54000000:return "host1x-sync"
    if 0x54000000<=addr<0x55000000:return "host1x-device"
    return "other-address"

def normalize(path,name):
    original=load(path)
    rows=original["events"]
    if len(rows)<20:raise RuntimeError("QTest evidence too short")
    events=[]
    for i,row in enumerate(rows):
        req,resp=row["command"],row["response"]
        if (m:=READ.fullmatch(req)):
            op,addr="read",int(m[1],16)
            if not (n:=REPLY.fullmatch(resp)):raise RuntimeError("Unobserved QTest read result: "+req)
            value=int(n[1],16)
        elif (m:=WRITE.fullmatch(req)):
            op,addr,value="write",int(m[1],16),int(m[2],16)
            if resp!="OK":raise RuntimeError("Rejected QTest write: "+req)
        else:raise RuntimeError("Unexpected QTest request "+req)
        events.append({"sequence":i+1,"experiment":name,
              "vantage":"external-native-qtest","operation":op,
              "effect_role":"sensor" if op=="read" else "actuator",
              "plane":plane(addr),"address":addr,"value":value,
              "qtest_request":req,"qtest_response":resp,
              "clock":"local-observed-command-order-only"})
    return events

def validate_sequence(rows,steps):
    after=0
    for op,addr,value in steps:
        found=next((i for i in range(after,len(rows))
             if rows[i]["operation"]==op and rows[i]["address"]==addr
             and rows[i]["value"]==value),None)
        if found is None:raise RuntimeError("Missing ordered QTest %s %#x %#x after event %d"%(op,addr,value,after))
        after=found+1
    return True

DMA_STEPS=[("read",DMA_TARGET,0),("write",PUT,1),("read",DMA_TARGET,0),
           ("write",PUT,0),("write",BAR1,0x10000000),("write",PUT,1),
           ("read",DMA_TARGET,0xBEEFCAFE),("read",GET,1)]
HOST_STEPS=[("read",SYNCPT,0),("write",PUT,1),("read",SYNCPT,0),
            ("write",PUT,0),("write",BAR1,0x10000000),("write",PUT,1),
            ("read",SYNCPT,1),("read",GET,1)]

def corrupted_read_refused(rows,steps,addr,positive):
    mutated=copy.deepcopy(rows)
    selected=next((x for x in reversed(mutated)
             if x["operation"]=="read" and x["address"]==addr and x["value"]==positive),None)
    if not selected:return False
    selected["value"]=0
    try:validate_sequence(mutated,steps)
    except RuntimeError:return True
    return False
def missing_gate_refused(rows,steps):
    muted=[x for x in rows if not (x["operation"]=="write" and x["address"]==BAR1 and x["value"]==0x10000000)]
    if len(muted)!=len(rows)-1:return False
    try:validate_sequence(muted,steps)
    except RuntimeError:return True
    return False

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("semaphore","host1x","maf","out"):
        p.add_argument("--"+opt,type=pathlib.Path,required=True)
    a=p.parse_args()
    semver,hostver=load(a.semaphore/"verdict.json"),load(a.host1x/"verdict.json")
    maf,adopt=load(a.maf/"maf-identity.json"),load(a.maf/"foundry-adoption.json")
    if not all((semver["pass"],hostver["pass"],maf["pass"])):
        raise RuntimeError("Required prior experiment did not pass")
    if (semver["binary_sha256"]!=QEMU_SHA or hostver["qemu_sha256"]!=QEMU_SHA
        or maf["binary_sha256"]!=QEMU_SHA):
        raise RuntimeError("QEMU binary identity disagreement")
    if (maf["foundry_digest"]!=MAF or adopt["artifact_identity"]["digest"]!=MAF
        or adopt["upstream"]["exact_revision"]!=DONOR
        or adopt["files"][0]["sha256"]!=QEMU_SHA):
        raise RuntimeError("Canonical MAF identity not verified")
    if (maf["artifact_promoted_or_approved"] or maf["selected_for_production"]
        or semver["physical_fidelity"] or hostver["hardware_fidelity_verified"]):
        raise RuntimeError("Unqualified admission or physical claims")
    sp=a.semaphore/"qtest-transcript.json"
    hp=a.host1x/"qtest-gpfifo-trace.json"
    sem,host=normalize(sp,"gpu-dma"),normalize(hp,"gpu-host1x")
    validate_sequence(sem,DMA_STEPS)
    validate_sequence(host,HOST_STEPS)
    neg={
      "dma_wrong_value_detected":corrupted_read_refused(sem,DMA_STEPS,DMA_TARGET,0xBEEFCAFE),
      "dma_missing_bar1_detected":missing_gate_refused(sem,DMA_STEPS),
      "host_wrong_value_detected":corrupted_read_refused(host,HOST_STEPS,SYNCPT,1),
      "host_missing_bar1_detected":missing_gate_refused(host,HOST_STEPS)
    }
    if not all(neg.values()):raise RuntimeError("Independent critic negative control failure")
    events=sem+host
    counts={"read_sensors":sum(x["operation"]=="read" for x in events),
            "write_actuators":sum(x["operation"]=="write" for x in events)}
    report={
       "schema":"cre.accelerator.observation-graph/1",
       "fidelity":"F2_EXTERNAL_QTEST_MULTI_VANTAGE_CORRELATION",
       "subject":"Tegra X1 virtual GPU/GMMU/DMA and host1x",
       "model_source":"yellows8/tegra_qemu","source_revision":DONOR,
       "emulator_binary_sha256":QEMU_SHA,
       "foundry":{"identity_kind":"content-manifest","digest":MAF,
                  "logical_id":maf["logical_id"],"approved":False},
       "source_runs":[46335863342,46336069081,46338424204],
       "transcript_sha256":{"gpu_dma":sha(sp),"gpu_host1x":sha(hp)},
       "event_count":len(events),"event_roles":counts,
       "planes":sorted(set(x["plane"] for x in events)),
       "observed_transitions":[
         {"path":"GPU_GPFIFO_GMMU_DMA","disabled_value":0,
          "enabled_value":0xBEEFCAFE,"gp_get":1},
         {"path":"GPU_GPFIFO_HOST1X_SYNC","disabled_value":0,
          "enabled_value":1,"gp_get":1}],
       "critic_negative_controls":neg,"critic_pass":True,
       "physical_jetson_observed":False,
       "internal_gpu_method_directly_observed":False,
       "hardware_cycle_timestamp_observed":False,
       "nvidia_vendor_firmware_executed":False,
       "shader_execution_verified":False,
       "pass":True,
       "next":"Instrument native QEMU GPU parser and DMA callbacks as independent in-model sensors, then correlate with external QTest evidence."
    }
    a.out.mkdir(parents=True,exist_ok=True)
    # Keep machine keys and original bytes intact. Separate actual observation
    # from inferred device roles and the commanding actuator surface.
    (a.out/"accelerator-observations.json").write_text(json.dumps(events,indent=2)+"\n")
    (a.out/"accelerator-correlation.json").write_text(json.dumps(report,indent=2)+"\n")
    md=[
      "# CRE Accelerator Observation Graph", "",
      "MAF content-manifest candidate identity: "+MAF,
      "QEMU binary SHA256: "+QEMU_SHA,"",
      "External QTest observed %d events; %d read sensors and %d controlled write actuators."%(len(events),counts["read_sensors"],counts["write_actuators"]),
      "Controlled GPU DMA effect: guest RAM 0 to BEEFCAFE; disabled BAR1 negative remained 0.",
      "Controlled GPU host1x effect: syncpoint 0 to 1; disabled BAR1 negative remained 0.",
      "Four independently mutated or omitted-control traces were refused.",
      "",
      "These are external MMIO and guest-memory readbacks. They are NOT direct internal GPU instruction traces or physical hardware clocks.",
      "The same machine JSON supports human review, deterministic automation and reasoning agents. Effects requested by an actor do not authenticate their own results.",
      "Next: use source-instrumented device-model event probes as an independent in-model vantage.", ""
    ]
    (a.out/"accelerator-correlation.md").write_text("\n".join(md))
    print(json.dumps({"pass":True,"events":len(events),"sensor_reads":counts["read_sensors"],
         "actuator_writes":counts["write_actuators"],"maf":MAF,
         "fidelity":report["fidelity"],"negative_controls":neg},indent=2))
if __name__=="__main__":main()
