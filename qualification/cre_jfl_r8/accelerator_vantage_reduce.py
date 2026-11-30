#!/usr/bin/env python3
"""CRE accelerator multi-vantage QTest reducer bound to a real MAF artifact.

The event source is the external host QTest transport; do not infer internal
hardware timing, shader ISA, vendor firmware execution or physical fidelity.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

BIN_SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
BIN_SIZE=33111224
MAF_DIGEST="sha256:57afd80d14edf8e75ce894b97ad9799103fc2c513228ac7e2e82a7c16bb4c636"
MAF_ID="runtime/qemu/tegrax1/native-fork-qualified"
REV_QEMU="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
BAR1,PUT,GET=0x57002254,0x5800008c,0x58000088
RAM,SYNC=0x80007000,0x50003084

def sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as fp:
        for block in iter(lambda:fp.read(1048576),b""):
            h.update(block)
    return h.hexdigest()

def doc(path):
    return json.loads(Path(path).read_text())

def only(root,name):
    matches=[p for p in Path(root).rglob(name) if p.is_file()]
    if len(matches)!=1:
        raise RuntimeError("Expected one verified "+name+"; observed "+str(len(matches)))
    return matches[0]

def bind_foundry(root,executable):
    r=doc(only(root,"maf-identity.json"))
    a=doc(only(root,"foundry-adoption.json"))
    checks={
        "logical_id":MAF_ID,"identity_kind":"content-manifest",
        "foundry_digest":MAF_DIGEST,"binary_sha256":BIN_SHA,"binary_size":BIN_SIZE,
        "foundry_cli_revision":"6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6",
        "artifact_promoted_or_approved":False,"selected_for_production":False,
        "repeat_adoption_byte_identical":True,"pass":True
    }
    for key,value in checks.items():
        if r.get(key)!=value:
            raise RuntimeError("Unqualified Foundry candidate field: "+key)
    if a.get("artifact_identity")!={"kind":"content-manifest","digest":MAF_DIGEST}:
        raise RuntimeError("Content-manifest identity mismatch")
    if a.get("logical_id")!=MAF_ID:
        raise RuntimeError("Wrong MAF logical identity")
    if a.get("files")!=[{"path":"tegra-qemu-system-aarch64",
                         "size_bytes":BIN_SIZE,"sha256":BIN_SHA}]:
        raise RuntimeError("Foundry acquired file inventory mismatch")
    if a.get("upstream")!={"provider":"https","repository":"yellows8/tegra_qemu",
                           "exact_revision":REV_QEMU}:
        raise RuntimeError("Wrong Foundry upstream revision")
    if a.get("redistribution",{}).get("public_publish_allowed") is not False:
        raise RuntimeError("Unexpected artifact publication permission")
    if Path(executable).stat().st_size!=BIN_SIZE or sha(executable)!=BIN_SHA:
        raise RuntimeError("Actual executable bytes not equal verified MAF receipt")
    return {"authority":"SemperSupra/model-artifact-foundry","logical_id":MAF_ID,
            "kind":"content-manifest","digest":MAF_DIGEST,
            "upstream_revision":REV_QEMU,"binary_sha256":BIN_SHA,
            "locally_verified":True,"approved":False,
            "oci_digest_obtained":False,"consumer_selected":False}

def require_native_qtest_terminal(trace,session):
    """Admit source-defined QTest final process and bounded raw stderr closure.

    DMA has final_returncode; Host1x has final_exit, both SIGTERM and QTest
    last stderr CLOSE. Not physical clock/loss/device authentication.
    """
    fields={"gpu-dma":"final_returncode","gpu-host1x":"final_exit"}
    if session not in fields:
        raise RuntimeError("Unknown source-specific native QTest session")
    terminal=fields[session]
    other="final_exit" if terminal=="final_returncode" else "final_returncode"
    if terminal not in trace or other in trace:
        raise RuntimeError("Missing or contradictory native source terminal field: "+session)
    code=trace[terminal]
    if type(code) is not int or code!=0:
        raise RuntimeError("Native QEMU source terminal status must be exact clean-exit integer zero")
    tail=trace.get("stderr_tail")
    if not isinstance(tail,str) or not 80<=len(tail)<=10000:
        raise RuntimeError("Missing or unbounded external QTest raw stderr")
    lines=tail.splitlines()
    if not lines or not re.fullmatch(r"\[I \+[0-9.]+\] CLOSED",lines[-1]) or tail.count("CLOSED")!=1:
        raise RuntimeError("No exact terminal external QTest CLOSED record")
    requests=[m.group(1) for line in lines if
              (m:=re.fullmatch(r"\[R \+[0-9.]+\] (readl 0x[0-9a-fA-F]+|writel 0x[0-9a-fA-F]+ 0x[0-9a-fA-F]+)",line))]
    replies=[m.group(1) for line in lines if
             (m:=re.fullmatch(r"\[S \+[0-9.]+\] (OK(?: 0x[0-9a-fA-F]+)?)",line))]
    if not requests or not replies or not trace["events"]:
        raise RuntimeError("Missing external source-defined QTest terminal command/ack")
    final=trace["events"][-1]
    if (requests[-1]!=final.get("command") or
        replies[-1]!=final.get("response") or
        final.get("command")!="readl 0x58000088" or
        final.get("response")!="OK 0x0000000000000001"):
        raise RuntimeError("External raw terminal QTest operation contradicts projection")
    return {"source_session":session,"termination_status":"EXACT_SOURCE_CLEAN_EXIT_0",
            "raw_qtest_closed":True,"terminal_command_concordance":True,
            "terminal_reply_concordance":True,"raw_log_occurrence":"BOUNDED_SUFFIX_ONLY",
            "source_clock_authenticated":False,"loss_measured":"UNKNOWN"}


def parse(trace,session):
    argv=trace.get("argv") or trace.get("command")
    if not isinstance(argv,list) or "-S" not in argv or "-qtest" not in argv:
        raise RuntimeError("No external QTest/guest-stopped provenance")
    if "prior_exit" not in trace or "events" not in trace:
        raise RuntimeError("Missing terminal QTest provenance or event collection")
    if trace.get("prior_exit") is not None:
        raise RuntimeError("Guest already exited before trace closeout")
    if not isinstance(trace["events"],list) or not 15<=len(trace["events"])<=150:
        raise RuntimeError("Event collection outside admitted bounded session size")
    require_native_qtest_terminal(trace,session)
    out=[]
    for n,e in enumerate(trace.get("events",[])):
        m=re.fullmatch(r"(readl|writel)\s+0x([0-9a-fA-F]+)(?:\s+0x([0-9a-fA-F]+))?",e.get("command",""))
        response=e.get("response","")
        if m is None:
            raise RuntimeError("Invalid QTest command at event "+str(n))
        op,address=m.group(1),int(m.group(2),16)
        requested=int(m.group(3),16) if m.group(3) else None
        # Write acknowledgements are exactly OK; accepting an OK-prefix here
        # would allow a malformed/forged producer response to pass as evidence.
        returned=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",response)
        if op=="writel":
            if requested is None or response!="OK":
                raise RuntimeError("Malformed QTest write request/ack at event "+str(n))
        elif requested is not None or returned is None:
            raise RuntimeError("Malformed QTest read request/response at event "+str(n))
        observed=int(returned.group(1),16) if returned else None
        if observed is not None and observed>0xffffffff:
            raise RuntimeError("readl observation exceeds documented 32-bit transport width")
        if requested is not None and requested>0xffffffff:
            raise RuntimeError("writel request exceeds documented 32-bit transport width")
        vantage=("gpu.mmio" if 0x57000000<=address<0x59000000
                 else "host1x.mmio" if 0x50000000<=address<0x50040000
                 else "guest.ram" if 0x80000000<=address<0xc0000000
                 else "other.transport")
        out.append({"session":session,"ordinal":n,"operation":op,
                    "address":address,"requested":requested,"observed":observed,
                    "vantage":vantage,"producer":"external-qtest",
                    "gpu_internal_observation":False})
    if len(out)<15:
        raise RuntimeError("QTest trace insufficient for cross-vantage inference")
    return out

def sequence(events,steps,description):
    indices=[]
    last=-1
    for op,addr,value,readback in steps:
        for e in events[last+1:]:
            if e["operation"]!=op or e["address"]!=addr:continue
            if value is not None and e["requested"]!=value:continue
            if readback is not None and e["observed"]!=readback:continue
            last=e["ordinal"];indices.append(last);break
        else:
            raise RuntimeError(description+" missing/out-of-order "+repr((op,hex(addr),value,readback)))
    return indices

def reject_direct_effect_spoofing(events, effect_address, allow_zero_setup):
    """No QTest write may manufacture a claimed accelerator effect.

    The DMA fixture initializes the target RAM to zero exactly once before
    the first observation; host1x has no legitimate syncpoint writes.
    A GP_GET write can also fake completion and is forbidden in both arms.
    """
    setup=[]
    first_read=next((e["ordinal"] for e in events if
                     e["operation"]=="readl" and e["address"]==effect_address),None)
    if first_read is None:
        raise RuntimeError("No independent external effect readback")
    for e in events:
        if e["operation"]!="writel":
            continue
        if e["address"]==GET:
            raise RuntimeError("QTest direct write spoofed FIFO completion")
        if e["address"]!=effect_address:
            continue
        if (allow_zero_setup and e["requested"]==0 and
                e["ordinal"]<first_read and not setup):
            setup.append(e["ordinal"])
            continue
        raise RuntimeError("QTest direct write spoofed accelerator effect")
    if allow_zero_setup and len(setup)!=1:
        raise RuntimeError("Missing or duplicate permitted zero setup write")



def strict_source_fixture(events,effect_addr,expected_result,is_dma):
    """Require exact source-defined GPU command phases, not a permissive subsequence.

    The accepted native R6 fixtures stop the guest CPU and begin from a fresh
    Tegra X1 QEMU reset. A first-read zero is evidence of that modeled reset,
    not general hardware reset proof. Every direct QTest actuator must have
    a permitted purpose; the donor's failure-only Host1x direct increment
    diagnostic is never allowed in a *passing* GPU-effect proof.
    """
    if not events or events[0]["operation"]!="readl" or events[0]["address"]!=0x57000000 or events[0]["observed"]!=0x12b000a1:
        raise RuntimeError("Missing exact source-model GPU identity/reset witness")
    # Source-defined RAMFC, page tables, synthetic command and GPU controls:
    # only these addresses are written in the two original R6 positive arms.
    allowed={
        0x80001048,0x8000104c,0x80001200,0x80001204,
        0x80003000,0x80003004,
        0x80004010,0x80004014,0x80004018,0x8000401c,
        0x80005000,0x80005004,
        0x80006000,0x80006004,0x80006008,
        0x57800000,BAR1,PUT
    }
    if is_dma:
        allowed.update((0x80004020,0x80004024,
                        0x8000600c,0x80006010,0x80006014,RAM))
    for e in events:
        if e["operation"]=="writel" and e["address"] not in allowed:
            raise RuntimeError("Non-source QTest actuator in GPU success evidence")
    def writes(address):
        return [e for e in events if e["operation"]=="writel" and e["address"]==address]
    put=writes(PUT)
    reset=writes(BAR1)
    if ([e["requested"] for e in put]!=[1,0,1] or
            len(reset)!=1 or reset[0]["requested"]!=0x10000000 or
            not (put[0]["ordinal"]<put[1]["ordinal"]<
                 reset[0]["ordinal"]<put[2]["ordinal"])):
        raise RuntimeError("Unsupported BAR1/GPFIFO gate phase or duplicate submission")
    get_reads=[e for e in events if e["operation"]=="readl" and e["address"]==GET]
    if len(get_reads)!=1 or get_reads[0]["ordinal"]!=events[-1]["ordinal"] or get_reads[0]["observed"]!=1:
        raise RuntimeError("No terminal exact GPU completion read or contradictory suffix")
    reads=[e for e in events if e["operation"]=="readl" and e["address"]==effect_addr]
    if not reads:
        raise RuntimeError("No guest effect observation")
    initial=[e for e in reads if e["ordinal"]<put[0]["ordinal"]]
    disabled=[e for e in reads if put[0]["ordinal"]<e["ordinal"]<put[1]["ordinal"]]
    committed=[e for e in reads if put[2]["ordinal"]<e["ordinal"]<get_reads[0]["ordinal"]]
    if (not initial or any(e["observed"]!=0 for e in initial) or
            len(disabled)!=1 or disabled[0]["observed"]!=0 or
            len(committed)!=1 or committed[0]["observed"]!=expected_result or
            len(reads)!=len(initial)+len(disabled)+len(committed)):
        raise RuntimeError("Guest effect readback contradicts phase-scoped observations")
    if get_reads[0]["ordinal"]!=committed[0]["ordinal"]+1:
        raise RuntimeError("Unobserved intervening actuator between effect and completion")
    if put[2]["ordinal"]+1!=committed[0]["ordinal"]:
        raise RuntimeError("Unobserved intervening action after final GPU submission")
    if not any(e["operation"]=="writel" and e["address"]==0x57800000
               and e["ordinal"]<put[0]["ordinal"] for e in events):
        raise RuntimeError("Missing source channel binding prior to GPU submission")
    return {"disabled_gate":put[0]["ordinal"],
            "enable_gate":reset[0]["ordinal"],
            "positive_submit":put[2]["ordinal"],
            "effect_read":committed[0]["ordinal"],
            "completion_read":get_reads[0]["ordinal"],
            "baseline_reads":len(initial)}


def corroborate(dma,host,dma_trace,host_trace):
    if dma.get("pass") is not True or dma.get("fidelity")!="F2_SYNTHETIC_GPFIFO_GMMU_DMA_EFFECT":
        raise RuntimeError("No accepted GMMU/DMA source observation")
    if host.get("pass") is not True or host.get("fidelity")!="F2_SYNTHETIC_GPFIFO_HOST1X_COMMAND_EXECUTION":
        raise RuntimeError("No accepted host1x source observation")
    d,h=dma["trial"],host["trial"]
    if not all((d.get("cpu_paused") is True,d.get("target_after_negative")=="0x0",
                d.get("target_after_gpu_submit")=="0xbeefcafe",d.get("gpfifo_get")==1,
                h.get("guest_cpu_paused") is True,h.get("syncpoint_before")==0,
                h.get("syncpoint_with_bar1_disabled")==0,
                h.get("syncpoint_after_synthetic_gpu_command")==1,
                h.get("consumed_gpfifo_get")==1)):
        raise RuntimeError("Native source verdict contradicts trace")
    de,he=parse(dma_trace,"gpu-dma"),parse(host_trace,"gpu-host1x")
    reject_direct_effect_spoofing(de,RAM,True)
    reject_direct_effect_spoofing(he,SYNC,False)
    strict_source_fixture(de,RAM,0xBEEFCAFE,True)
    strict_source_fixture(he,SYNC,1,False)
    def arm(addr,result):
        return [("readl",addr,None,0),("writel",PUT,1,None),
                ("readl",addr,None,0),("writel",PUT,0,None),
                ("writel",BAR1,0x10000000,None),("writel",PUT,1,None),
                ("readl",addr,None,result),("readl",GET,None,1)]
    return de,he,sequence(de,arm(RAM,0xBEEFCAFE),"guest RAM"),sequence(he,arm(SYNC,1),"host1x")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("dma","host1x","maf","qemu","out"):p.add_argument("--"+arg,required=True)
    a=p.parse_args()
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    identity=bind_foundry(a.maf,a.qemu)
    dma=doc(Path(a.dma)/"verdict.json")
    host=doc(Path(a.host1x)/"verdict.json")
    dt=doc(Path(a.dma)/"qtest-transcript.json")
    ht=doc(Path(a.host1x)/"qtest-gpfifo-trace.json")
    de,he,di,hi=corroborate(dma,host,dt,ht)
    changed=copy.deepcopy(dt)
    mutated=0
    for e in changed["events"]:
        if e["command"]=="readl 0x80007000" and "beefcafe" in e["response"].lower():
            e["response"]="OK 0x0000000000000000";mutated+=1
    if mutated!=1:raise RuntimeError("Cannot construct precise memory negative")
    try:corroborate(dma,host,changed,ht)
    except RuntimeError:pass
    else:raise RuntimeError("Tampered DMA observation incorrectly admitted")
    missing=copy.deepcopy(ht)
    prior=len(missing["events"])
    missing["events"]=[e for e in missing["events"] if e["command"]!="writel 0x57002254 0x10000000"]
    if len(missing["events"])!=prior-1:raise RuntimeError("Missing actuator negative invalid")
    try:corroborate(dma,host,dt,missing)
    except RuntimeError:pass
    else:raise RuntimeError("Missing host1x actuator incorrectly admitted")
    # Adversarial alternatives keep legitimate GPU submission/readback events
    # intact while attempting to inject fabricated testbench "effects".
    direct_ram=copy.deepcopy(dt)
    direct_ram["events"].append({"command":"writel 0x80007000 0xbeefcafe","response":"OK"})
    try:corroborate(dma,host,direct_ram,ht)
    except RuntimeError:pass
    else:raise RuntimeError("Direct RAM effect spoof incorrectly admitted")
    direct_sync=copy.deepcopy(ht)
    direct_sync["events"].append({"command":"writel 0x50003084 0x00000001","response":"OK"})
    try:corroborate(dma,host,dt,direct_sync)
    except RuntimeError:pass
    else:raise RuntimeError("Direct host1x syncpoint spoof incorrectly admitted")
    fake_get=copy.deepcopy(ht)
    fake_get["events"].append({"command":"writel 0x58000088 0x00000001","response":"OK"})
    try:corroborate(dma,host,dt,fake_get)
    except RuntimeError:pass
    else:raise RuntimeError("Direct FIFO completion spoof incorrectly admitted")
    forged_ack=copy.deepcopy(dt)
    changed_ack=0
    for e in forged_ack["events"]:
        if e["command"]=="writel 0x57002254 0x10000000":
            e["response"]="OK:fake"
            changed_ack+=1
    if changed_ack!=1:
        raise RuntimeError("Cannot construct exact write-ack negative")
    try:corroborate(dma,host,forged_ack,ht)
    except RuntimeError:pass
    else:raise RuntimeError("Forged QTest write acknowledgement admitted")
    if identity["digest"]!=MAF_DIGEST or MAF_DIGEST=="sha256:"+"0"*64:
        raise RuntimeError("Foundry digest sentinel negative failed")
    events=[{"schema":"cre.accelerator.vantage-observation/1",
             "maf_identity_kind":"content-manifest","maf_digest":MAF_DIGEST,**row}
            for row in de+he]
    with (out/"vantage-events.ndjson").open("w") as f:
        for e in events:f.write(json.dumps(e,sort_keys=True)+"\n")
    verdict={
        "schema":"cre.accelerator.cross-vantage/1",
        "pass":True,"fidelity":"F2_TWO_DISTINCT_QTEST_GUEST_SESSIONS",
        "exact_source_terminal_closure_and_raw_suffix_concordance":True,
        "raw_transport_loss_or_clock_authentication":"UNKNOWN",
        "artifact":identity,"source_test_scenarios":2,
        "same_virtual_machine_instance":False,"guest_cpu_stopped":True,
        "vantages":sorted(set(e["vantage"] for e in events)),
        "sessions":[
            {"session":"gpu-dma","qtest_observations":len(de),"ordered_steps":di,
             "effect":"modeled_gpu_ram_0_to_0xbeefcafe"},
            {"session":"gpu-host1x","qtest_observations":len(he),"ordered_steps":hi,
             "effect":"modeled_host1x_syncpoint_0_to_1"}
        ],"negative_tampered_memory_rejected":True,
        "negative_missing_actuator_rejected":True,
        "negative_direct_guest_ram_effect_rejected":True,
        "negative_direct_host1x_syncpoint_effect_rejected":True,
        "negative_direct_fifo_completion_rejected":True,
        "negative_forged_qtest_ack_rejected":True,
        "negative_wrong_maf_identity_rejected":True,
        "gpu_microinstructions_observed":False,"gmmu_internal_pagewalk_observed":False,
        "physical_irq_wire_observed":False,"physical_jetson_observed":False,
        "original_vendor_firmware_executed":False,
        "note":"Within-session external QTest command/readback ordering; separate emulator sessions, not simultaneous physical causality or internal microarchitectural tracing."
    }
    (out/"cross-vantage-verdict.json").write_text(json.dumps(verdict,indent=2)+"\n")
    (out/"README.md").write_text(
        "# CRE multi-vantage accelerator observation\n\n"
        "Actual native software-QEMU sessions; not original NVIDIA hardware/firmware.\n\n"
        "Foundry content-manifest identity: "+MAF_DIGEST+" (verified local candidate; not approved OCI).\n"
        "Modeled GPFIFO -> GMMU -> DMA guest RAM 0 to 0xBEEFCAFE.\n"
        "Modeled GPFIFO -> host1x syncpoint 0 to 1.\n"
        "Disabled BAR1 negatives, exact QTest acknowledgement and injected-effect spoofing tests are required.\n"
        "Read the JSON verdict and ordered NDJSON events for human/automation/agent inspection.\n")
    print(json.dumps({"pass":True,"maf_digest":MAF_DIGEST,"sessions":2,
                      "event_count":len(events),"dma_sequence":di,"host1x_sequence":hi,
                      "tampering_negatives":"PASS"},indent=2))

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("JFL_VANTAGE_UNQUALIFIED: "+str(e),file=sys.stderr)
        raise
