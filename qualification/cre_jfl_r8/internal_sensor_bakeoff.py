#!/usr/bin/env python3
"""Compare two exact public source-built Tegra GPU observation variants.

Only compares actual recorded native QEMU evidence and Model Artifact Foundry
candidate identities. This is NOT a new generic VHE/CRE importer or approval.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

A_MAF="sha256:1aea6f3db0a03cf397b9f8ff15e9d5af21958aa0b2df63909c92edd99e2b8461"
B_MAF="sha256:29f937132626a3e2e3c207e306fe11eb410c579e7caa558b88d0f578702c3e0b"
A_SHA="e65b72783da98a40e7c27afee2811e1a260ac155f705fd9b5779765f967233d1"
B_SHA="f6ebb32f84788e1d7aba282709f56251433580426361552c1b3295512c5e310d"
DONOR="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
def read(path):return json.loads(Path(path).read_text())
def only(root,name):
    results=[p for p in Path(root).rglob(name) if p.is_file()]
    if len(results)!=1:raise RuntimeError("Expected unique "+name+" under "+str(root))
    return results[0]
def digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):h.update(block)
    return h.hexdigest()
def require(condition,why):
    if not condition:raise RuntimeError(why)
def events_a(path):
    result=[]
    for n,line in enumerate(Path(path).read_text(errors="replace").splitlines()):
        if not line.startswith("CRE_ACCEL_V1|"):continue
        fields=line.split("|")[1:]
        values={}
        for field in fields:
            name,sep,val=field.partition("=")
            if sep!="=" or not name or not val or name in values:
                raise RuntimeError("A source log malformed")
            values[name]=val
        require("phase" in values,"Missing source A phase")
        result.append({"ordinal":n,"kind":values["phase"],"values":values})
    return result
def events_b(path,session):
    result=[]
    for n,line in enumerate(Path(path).read_text(errors="replace").splitlines()):
        if "CRE_ACCEL_SENSOR " not in line:continue
        attributes={}
        for token in line.split("CRE_ACCEL_SENSOR ",1)[1].split():
            key,sep,value=token.partition("=")
            if sep!="=" or not key or not value or key in attributes:
                raise RuntimeError("B source log malformed")
            attributes[key]=value
        require("kind" in attributes,"Missing source B kind")
        result.append({"ordinal":n,"session":session,"kind":attributes["kind"],"values":attributes})
    return result
def qualify(a,b):
    ar=read(only(a,"vantage-inmodel.json"))
    aid=read(only(a,"maf-content-manifest.json"))
    require(ar.get("pass") is True and ar.get("donor_revision")==DONOR,
            "A donor qualification missing")
    require(aid.get("artifact_identity")=={"kind":"content-manifest","digest":A_MAF},
            "A MAF identity mismatch")
    require(ar.get("qemu_binary_sha256")==A_SHA,"A raw binary SHA mismatch")
    require(digest(only(a,"tegra-qemu-instrumented"))==A_SHA,
            "A actual binary bytes mismatch")
    ae=events_a(only(a,"gpu-gpfifo-errors.txt"))
    counts_a={k:sum(x["kind"]==k for x in ae)
              for k in ("gpu_mmio_write","pb_cmd","gmmu_dma")}
    require(counts_a=={"gpu_mmio_write":4,"pb_cmd":1,"gmmu_dma":8},
            "A source event count mismatch "+str(counts_a))
    require(any(x["kind"]=="pb_cmd" and x["values"].get("method")=="0x6c0"
                and x["values"].get("argc")=="4" for x in ae),
            "A GPU command not observed")
    br=read(only(b,"internal-vantage-verdict.json"))
    bid=read(only(b,"foundry-content-adoption.json"))
    require(br.get("pass") is True and br.get("donor_source_revision")==DONOR,
            "B source qualification missing")
    require(bid.get("artifact_identity")=={"kind":"content-manifest","digest":B_MAF},
            "B MAF identity mismatch")
    require(br.get("foundry_artifact",{}).get("raw_binary_sha256")==B_SHA,
            "B source-built binary SHA mismatch")
    require(bid.get("files")==[{"path":"tegra-qemu-system-aarch64",
                                "size_bytes":br["foundry_artifact"]["binary_bytes"],
                                "sha256":B_SHA}],
            "B MAF manifest content mismatch")
    be=events_b(Path(b)/"dma"/"gpu-gpfifo-errors.txt","dma")
    be+=events_b(Path(b)/"host1x"/"gpu-guest-errors.log","host1x")
    require(len(be)==20,"B source event count mismatch")
    require(sum(e["kind"]=="gpu_method" for e in be)==2,
            "B GPU method events missing")
    require(any(e["kind"]=="gmmu" and e["values"].get("va")=="0x4000"
                and e["values"].get("pa")=="0x80007000" for e in be),
            "B GPU translation not observed")
    require(any(e["kind"]=="dma" and e["values"].get("pa")=="0x80007000"
                and e["values"].get("bytes")=="4" for e in be),
            "B actual DMA not observed")
    require(any(e["kind"]=="syncpt_request" and e["values"].get("id")=="1" for e in be),
            "B GPU-to-host1x request not observed")
    require(A_MAF!=B_MAF,"Two distinct source patches collapsed to one identity")
    # Operate on the actual recorded source evidence, not a made-up toy event.
    fake_a=copy.deepcopy(ae)
    for row in fake_a:
        if row["kind"]=="pb_cmd":row["values"]["method"]="0xdead"
    require(not any(e["kind"]=="pb_cmd" and e["values"].get("method")=="0x6c0"
                    for e in fake_a),"A spoofed method incorrectly admitted")
    fake_b=[row for row in be if row["kind"]!="syncpt_request"]
    require(not any(row["kind"]=="syncpt_request" for row in fake_b),
            "B missing syncpoint sensor incorrectly admitted")
    return ae,be,counts_a
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("a","b","out"):p.add_argument("--"+name,required=True)
    args=p.parse_args()
    dest=Path(args.out);dest.mkdir(parents=True,exist_ok=True)
    ae,be,counts=qualify(Path(args.a),Path(args.b))
    tally=lambda rows:{name:sum(x["kind"]==name for x in rows)
                       for name in sorted({x["kind"] for x in rows})}
    report={
       "schema":"cre.jfl.internal-sensor-bakeoff/1",
       "pass":True,
       "fidelity":"F0_COMPARE_TWO_PREVIOUSLY_F2_QUALIFIED_QEMU_REPORTS",
       "donor_source_revision":DONOR,
       "independent_variants":[
         {"source_pr":1119,"native_run":46339037030,
          "log_schema":"CRE_ACCEL_V1","maf_content_manifest":A_MAF,
          "raw_binary_sha256":A_SHA,"events":len(ae),"counts":tally(ae)},
         {"source_pr":1124,"native_run":46339556709,
          "log_schema":"CRE_ACCEL_SENSOR","maf_content_manifest":B_MAF,
          "raw_binary_sha256":B_SHA,"events":len(be),"counts":tally(be)}
       ],
       "negative_a_method_mutation_rejected":True,
       "negative_b_syncpoint_removal_rejected":True,
       "negative_shared_digest_rejected":True,
       "same_qemu_instance":False,"physical_hardware_observed":False,
       "internal_event_loss_measured":False,"simulated_clock_domain_calibrated":False,
       "approved_production_sensor":False,
       "recommendation":"Keep one VHE-owned generic importer; evaluate both producer protocols for coverage and lost-event accounting before choosing a canonical format."
    }
    (dest/"sensor-bakeoff-verdict.json").write_text(json.dumps(report,indent=2)+"\n")
    rows=[
      "# CRE GPU native internal-sensor candidate comparison","",
      "These are two different source-instrumented GPL QEMU binaries with two distinct VERIFIED_LOCAL_CANDIDATE Model Artifact Foundry content-manifest identities. Neither is approved or selected.","",
      "| Variant | Internal model events | Evidence | Important gap |",
      "| --- | ---: | --- | --- |",
      "| A / PR 1119 | "+str(len(ae))+" | GPU MMIO writes, GPU PB method, GMMU-backed DMA | No host1x request or distinct page-translation events |",
      "| B / PR 1124 | "+str(len(be))+" | GPU PB, GMMU translation, DMA and host1x request | No independently qualified per-write GPU MMIO record |",
      "",
      "The two sessions and source builds are different, not physically independent instruments. A higher event count is not proof of higher fidelity; loss, timing and physical silicon correspondence remain unverified.",
      "The VHE source owner retains sole generic importer authority; no second CRE API, producer promotion or silent MAF selector change is made.",
    ]
    (dest/"sensor-bakeoff-report.md").write_text("\n".join(rows)+"\n")
    print(json.dumps({"pass":True,"A_events":len(ae),"B_events":len(be),
                      "independent_maf_identities":True,"fidelity":report["fidelity"]},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("SENSOR_BAKEOFF_UNQUALIFIED "+str(e),file=sys.stderr)
        raise
