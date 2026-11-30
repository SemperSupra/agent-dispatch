#!/usr/bin/env python3
"""Independent VHE R36-inspired Jetson native QTest terminal-boundary holdout.

Uses ACTUAL NEW native R6 GPU DMA+Host1x QEMU positive transcripts, not
fabricated fully-known simulator replies. Deliberately drop/forge source-
specific terminal fields/raw QTest closure and require fail-closed critic.
The original R12 16-case phase/actuator holdout is run separately.
"""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r8"))
import accelerator_vantage_reduce as reducer

def checked_change(t,field,fn):
    before=t[field]
    after=fn(before)
    if after==before:
        raise ValueError("Adversarial source mutation did not change "+field)
    t[field]=after

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dma",type=Path,required=True)
    p.add_argument("--host1x",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    out={"schema":"cre.jfl.r22.native-qtest-source-terminal-holdout/1",
         "pass":False,"physical_jetson_observed":False,
         "generic_vhe_go_importer_changed":False,
         "producer_authentication":"NOT_MEASURED",
         "cross_clock_or_raw_loss":"UNKNOWN",
         "source":"EXACT_NATIVE_PINNED_QEMU_R6_DMA_HOST1X_TRANSCRIPTS",
         "cases":[]}
    try:
        dma=reducer.doc(a.dma/"verdict.json")
        host=reducer.doc(a.host1x/"verdict.json")
        dt=reducer.doc(a.dma/"qtest-transcript.json")
        ht=reducer.doc(a.host1x/"qtest-gpfifo-trace.json")
        de,he,_,_=reducer.corroborate(dma,host,dt,ht)
        out["native_positive"]={"pass":True,"dma_events":len(de),"host1x_events":len(he),
                                "actual_source_exits":["final_returncode","final_exit"],
                                "raw_qtest_close":"SOURCE_DEFINED_CLOSED",
                                "guests_are_distinct_QEMU_instances":True}
        def reject(label,which,action):
            dcopy=copy.deepcopy(dt)
            hcopy=copy.deepcopy(ht)
            sample=dcopy if which=="dma" else hcopy
            action(sample, "final_returncode" if which=="dma" else "final_exit")
            try:reducer.corroborate(dma,host,dcopy,hcopy)
            except (RuntimeError,ValueError) as e:
                out["cases"].append({"name":which+":"+label,"rejected":True,
                                     "reason":str(e)[:165]})
            else:
                out["cases"].append({"name":which+":"+label,"rejected":False,
                                     "reason":"FALSE_ADMISSION"})
        for arm in ("dma","host1x"):
            reject("missing_terminal_exit_field",arm,lambda t,k:t.pop(k,None))
            reject("terminal_bool_false",arm,lambda t,k:t.update({k:False}))
            reject("terminal_nonzero_one",arm,lambda t,k:t.update({k:1}))
            reject("missing_stderr_tail",arm,lambda t,k:t.pop("stderr_tail",None))
            reject("missing_CLOSED_marker",arm,lambda t,k:checked_change(
                t,"stderr_tail",lambda x:x.replace("CLOSED","NOT_CLOSED",1)))
            reject("forged_final_raw_reply",arm,lambda t,k:checked_change(
                t,"stderr_tail",lambda x:x[:x.rfind("OK 0x0000000000000001")]+
                "OK 0x0000000000000000"+x[x.rfind("OK 0x0000000000000001")+len("OK 0x0000000000000001"):]))
            reject("forged_last_raw_request",arm,lambda t,k:checked_change(
                t,"stderr_tail",lambda x:x.replace(
                    "readl 0x58000088","readl 0x5800008c")))
            reject("duplicated_close_marker",arm,lambda t,k:checked_change(
                t,"stderr_tail",lambda x:x.replace(
                    "CLOSED", "CLOSED\n[I +0.999999] CLOSED",1)))
            reject("wrong_source_terminal_field",arm,lambda t,k:(
                t.__setitem__("final_exit" if k=="final_returncode" else "final_returncode",t.pop(k))))
        out["pass"]=len(out["cases"])==18 and all(x["rejected"] for x in out["cases"])
        out["verdict"]="NATIVE_SOURCE_BOUND_TERMINAL_NEGATIVES_REJECTED" if out["pass"] else "TERMINAL_ADMISSION_UNQUALIFIED"
    except Exception as e:
        out["error"]=str(e)
    (a.out/"r22-terminal-holdout.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:out.get(k) for k in ("pass","native_positive","verdict","cases","error")},indent=2))
    return 0 if out["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
