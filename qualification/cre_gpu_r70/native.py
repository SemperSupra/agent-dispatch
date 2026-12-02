#!/usr/bin/env python3
"""Native paused-QEMU checks of opt-in empty-runlist behavior only."""
import importlib.util
import pathlib
import sys
import json
import hashlib

sys.dont_write_bytecode = True
src = pathlib.Path(__file__).resolve().parents[1] / "cre_gpu_r68_r69" / "probe.py"
spec = importlib.util.spec_from_file_location("r68", src)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

def need(x, why):
    if not x:
        raise RuntimeError(why)
def model(name, enabled):
    n = r.Native("r70-" + name)
    if enabled:
        n.argv += ["-global", "driver=tegra.gpu,property=cre-r70-empty-runlist,value=on"]
    return n
def property_check(n, enabled):
    actual = n.cmd("qom-get", {"path": n.gpu, "property": "cre-r70-empty-runlist"})
    need(actual is enabled, ("opt-in property mismatch", enabled, actual))
def step(n, cases, key, reg, val, edges, fields=None):
    v = n.window(lambda: n.set(reg, val))
    cases[key] = v
    need(v["irq"] == edges, (key, "irq", v))
    for k, expected in (fields or {}).items():
        need(v["values"][k] == expected, (key, k, v))
    return v
def gates(n, cases):
    step(n, cases, "en", "en_stall", 1, [])
    step(n, cases, "mask", "mask_stall", 0x100, [])
    step(n, cases, "fifo_enable", "fifo_en0", 0x40000000, [])
def run():
    rows = {}
    with model("default", False) as n:
        property_check(n, False)
        c = {}
        step(n,c,"empty_no_completion","submit",0,[],{"runlist":0,"fifo":0,"mc_stall":0})
        step(n,c,"legacy","legacy",3,[["raise",1]],{"runlist":3,"mc_stall":0})
        step(n,c,"partial_clear","runlist",1,[],{"runlist":2})
        step(n,c,"final_clear","runlist",2,[["lower",1]],{"runlist":0})
        step(n,c,"donor_fifo_storage","fifo",0x40000000,[],{"fifo":0x40000000})
        rows["default"]=c
    with model("gates", True) as n:
        property_check(n, True)
        c={}
        step(n,c,"absent_ack","fifo",0x40000000,[],{"fifo":0})
        step(n,c,"forged_mc","mc_stall",0x100,[],{"mc_stall":0})
        step(n,c,"empty_disabled","submit",0,[],{"runlist":1,"fifo":0x40000000,"engine0":0,"mc_stall":0})
        step(n,c,"late_en","en_stall",1,[])
        step(n,c,"late_mask","mask_stall",0x100,[])
        step(n,c,"late_fifo","fifo_en0",0x40000000,[["raise",0]],{"mc_stall":0x100})
        for reg,off,on in [("en_stall",0,1),("mask_stall",0,0x100),("fifo_en0",0,0x40000000)]:
            step(n,c,reg+"_off",reg,off,[["lower",0]],{"runlist":1,"fifo":0x40000000})
            step(n,c,reg+"_on",reg,on,[["raise",0]],{"mc_stall":0x100})
        step(n,c,"premature_fifo_ack","fifo",0x40000000,[],{"runlist":1,"fifo":0x40000000})
        step(n,c,"runlist_ack","runlist",1,[],{"runlist":0,"fifo":0x40000000})
        step(n,c,"fifo_ack","fifo",0x40000000,[["lower",0]],{"fifo":0,"mc_stall":0})
        rows["gates"]=c
    with model("mixed", True) as n:
        property_check(n, True)
        c={};gates(n,c)
        step(n,c,"legacy","legacy",3,[["raise",1]],{"runlist":3,"fifo":0})
        step(n,c,"driver","submit",0,[["raise",0]],{"runlist":3,"fifo":0x40000000})
        step(n,c,"shared_bit_ack","runlist",1,[],{"runlist":2})
        step(n,c,"fifo_ack","fifo",0x40000000,[["lower",0]],{"fifo":0,"mc_stall":0})
        step(n,c,"legacy_ack","runlist",2,[["lower",1]],{"runlist":0})
        rows["mixed"]=c
    with model("unsupported", True) as n:
        property_check(n, True)
        c={};gates(n,c)
        step(n,c,"nonempty","submit",1,[],{"engine0":0x100000,"runlist":0,"fifo":0})
        step(n,c,"cannot_forge_idle","engine0",0,[],{"engine0":0x100000})
        step(n,c,"empty_after_block","submit",0,[],{"engine0":0x100000,"runlist":0,"fifo":0})
        c["system_reset"] = n.cmd("system_reset")
        need(n.cmd("query-status")["running"] is False, "reset unexpectedly ran CPU")
        c["reset_snapshot"] = n.snapshot()
        need(all(c["reset_snapshot"][k]==0 for k in ("engine0","runlist","fifo","mc_stall","en_stall","mask_stall","fifo_en0")), c)
        gates(n,c)
        step(n,c,"recovered_empty","submit",0,[["raise",0]],{"engine0":0,"runlist":1})
        step(n,c,"ack_runlist","runlist",1,[],{"runlist":0})
        step(n,c,"ack_fifo","fifo",0x40000000,[["lower",0]],{"fifo":0})
        rows["unsupported"]=c
    with model("other_engine", True) as n:
        property_check(n, True)
        c={};gates(n,c)
        step(n,c,"other_engine","submit",0x100000,[],{"engine0":0x100000,"runlist":0,"fifo":0})
        rows["other_engine"]=c
    return rows

if __name__=="__main__":
    r.OUT.mkdir(exist_ok=True)
    rows=run()
    receipt={"schema":"cre.gpu.r70.native-empty-runlist-candidate/1",
             "candidate_binary_sha256":hashlib.sha256(pathlib.Path("qemu").resolve().read_bytes()).hexdigest(),
             "source_probe_sha256":hashlib.sha256(src.read_bytes()).hexdigest(),
             "rows":rows,"native_cpu_paused":True,"opt_in_default_off":True,
             "empty_engine0_only":True,"nonempty_supported":False,
             "dma_read_qualified":False,"actual_driver_executed":False,
             "physical_equivalence":False,"migration_qualified":False}
    r.write_json("r70-receipt.json",receipt)
    print("R70_NATIVE_PASS",json.dumps({"scenarios":list(rows),"steps":sum(len(c) for c in rows.values()),"binary_sha256":receipt["candidate_binary_sha256"]},sort_keys=True))
