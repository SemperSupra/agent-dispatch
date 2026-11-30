#!/usr/bin/env python3
"""Independent R34 holdout against the *actual native* R6 GPU/host1x QTest traces.

No new generic CRE importer. Failure-only direct Host1x increment is forbidden
when a producer asserts a successful GPU-generated syncpoint effect. Source,
phase, terminal session and width controls are tested with original mutations.
"""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r8"))
import accelerator_vantage_reduce as reducer

def find(events,predicate):
    for i,e in enumerate(events):
        if predicate(e):
            return i
    raise ValueError("Required actual fixture event missing")

def insert_command(trace, index, command, response="OK"):
    trace["events"].insert(index,{"command":command,"response":response})

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dma",type=Path,required=True)
    parser.add_argument("--host",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    args.out.mkdir(exist_ok=True)
    d=reducer.doc(args.dma/"verdict.json")
    h=reducer.doc(args.host/"verdict.json")
    dt=reducer.doc(args.dma/"qtest-transcript.json")
    ht=reducer.doc(args.host/"qtest-gpfifo-trace.json")
    result={"schema":"cre.jfl.r12.source-specific-critic-holdout/1",
            "pass":False,"native_source_provenance":"exact prior GPL Tegra QEMU native R6 same-run fixture",
            "physical_silicon_observed":False,"native_cre_runtime_connected":False,
            "generic_vhe_importer_modified":False,"cases":[]}
    try:
        de,he,di,hi=reducer.corroborate(d,h,dt,ht)
        result["native_positive"]={"pass":True,"dma_qtest_events":len(de),
                                    "host_qtest_events":len(he),
                                    "dma_indices":di,"host_indices":hi}
        def reject(name, mutator):
            td=copy.deepcopy(dt)
            th=copy.deepcopy(ht)
            mutator(td,th)
            try:reducer.corroborate(d,h,td,th)
            except (RuntimeError,ValueError) as exc:
                result["cases"].append({"name":name,"rejected":True,
                                       "reason":str(exc)[:180]})
            else:
                result["cases"].append({"name":name,"rejected":False,
                                       "reason":"INVALID_ADMISSION"})
        def mutate_effect(td,th):
            i=find(td["events"],lambda e:e["command"]=="readl 0x80007000" and "beefcafe" in e["response"].lower())
            td["events"][i]["response"]="OK 0x0000000000000000"
        reject("altered_true_dma_effect",mutate_effect)
        def mutate_wrong_ack(td,th):
            i=find(td["events"],lambda e:e["command"]=="writel 0x57002254 0x10000000")
            td["events"][i]["response"]="OK:fake"
        reject("forged_write_ack",mutate_wrong_ack)
        reject("missing_prior_exit",lambda td,th:td.pop("prior_exit",None))
        reject("readl_over_32_bits",lambda td,th:td["events"][0].update(response="OK 0x100000000"))
        reject("host1x_direct_increment",lambda td,th: insert_command(th,
             find(th["events"],lambda e:e["command"]=="readl 0x50003084" and e["response"].strip().endswith("0001")),
             "writel 0x50002f60 0x00000002"))
        reject("non_source_mmio_actuator",lambda td,th:insert_command(th,10,
             "writel 0x54000000 0x00000001"))
        reject("direct_get_spoof",lambda td,th:insert_command(th,len(th["events"])-1,
             "writel 0x58000088 0x00000001"))
        reject("direct_ram_effect_spoof",lambda td,th:insert_command(td,len(td["events"])-2,
             "writel 0x80007000 0xbeefcafe"))
        reject("extra_put_submission",lambda td,th:insert_command(dt if False else th,
             find(th["events"],lambda e:e["command"]=="writel 0x57002254 0x10000000"),
             "writel 0x5800008c 0x00000001"))
        reject("premature_gate_enable",lambda td,th:insert_command(th,
             find(th["events"],lambda e:e["command"]=="writel 0x5800008c 0x00000001"),
             "writel 0x57002254 0x10000000"))
        reject("gate_turned_off_after_enable",lambda td,th:insert_command(th,
             find(th["events"],lambda e:e["command"]=="readl 0x50003084" and e["response"].strip().endswith("0001")),
             "writel 0x57002254 0x00000000"))
        reject("false_negative_effect",lambda td,th:th["events"][find(th["events"],lambda e:
             e["command"]=="readl 0x50003084" and e["response"].strip().endswith("0000"))].update(response="OK 0x0000000000000001"))
        reject("contradictory_late_readback",lambda td,th:insert_command(td,len(td["events"]),
             "readl 0x80007000","OK 0x0000000000000000"))
        reject("spurious_post_effect_transport",lambda td,th:insert_command(th,len(th["events"])-1,
             "readl 0x50003084","OK 0x0000000000000001"))
        reject("missing_bar1_actuator",lambda td,th:th.update(events=[
            e for e in th["events"] if e["command"]!="writel 0x57002254 0x10000000"]))
        reject("missing_guest_cpu_stop",lambda td,th:th.update(command=[
            v for v in th["command"] if v!="-S"]))
        negative_pass=all(c["rejected"] for c in result["cases"])
        result["pass"]=negative_pass and len(result["cases"])==16
        result["verdict"]="SOURCE_GATED_NATIVE_POSITIVE_AND_ADVERSARIAL_NEGATIVES" if result["pass"] else "SOURCE_CRITIC_UNQUALIFIED"
    except Exception as exc:
        result["error"]=str(exc)
    (args.out/"r12-critic-holdout.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result.get(k) for k in ("pass","verdict","native_positive","cases","error")},indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
