#!/usr/bin/env python3
"""Actual native evidence only; no speculative PRNG diagnosis."""
import bisect,collections,hashlib,json,os,pathlib,re
e=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37/evidence";p=e/"native"
d=json.loads((p/"receipt.json").read_text())
assert d["actual_tf_a_to_original_linux_entry"]
assert all(d["profiles"][k]["uart_bytes"]==0 for k in ("no_car","no_branch"))
f=d["profiles"]["full"];raw=(p/"full-uart.txt").read_bytes()
assert hashlib.sha256(raw).hexdigest()==f["uart_sha256"]
lines=raw.decode(errors="replace").splitlines()
first=next((i for i,l in enumerate(lines) if any(s in l for s in ("Kernel panic - not syncing:","Internal error: Oops","kernel BUG at","Unable to handle"))),len(lines))
starts=[i for i,l in enumerate(lines) if "Linux version 4.9." in l]
assert starts
end=min(first,starts[1] if len(starts)>1 else len(lines))
calls=collections.Counter();returns=collections.Counter()
for l in lines[:end]:
    m=re.search(r"calling\s+(\S+)\s+@\s+(\d+)",l)
    if m:calls[m[1]]+=1
    m=re.search(r"initcall\s+(\S+)\s+returned\s+(-?\d+)",l)
    if m:returns[m[1]]+=1
symbols=sorted((int(x[0],16),x[2]) for l in pathlib.Path("original/System.map").read_text().splitlines() if len(x:=l.split())==3 and x[1] in ("t","T","w","W"))
addrs=[x[0] for x in symbols]
def pc_symbol(pc):
    if pc is not None and addrs[0]<=pc<=addrs[-1]:
        i=bisect.bisect_right(addrs,pc)-1
        return {"symbol":symbols[i][1],"offset":pc-addrs[i]}
    return None
samples=[];elapsed=0
for s in f["samples"]:
    elapsed+=s["interval_s"];allr=s.get("all_cpu_registers")
    pcs=[] if not allr else [int(v,16) for v in re.findall(r"\bPC\s*=\s*(?:0x)?([0-9a-f]+)",allr,re.I)]
    samples.append({"elapsed_sample_delay_s":elapsed,"uart_bytes":s["uart_bytes"],"selected_pc":hex(s["pc"]) if s["pc"] is not None else None,"selected_nearest_symbol_unconfirmed":pc_symbol(s["pc"]),"all_cpu_pcs":[{"pc":hex(v),"nearest_text_symbol_unconfirmed":pc_symbol(v)} for v in pcs]})
assert len(samples)==15 and any(len(x["all_cpu_pcs"])>=2 for x in samples)
r={"schema":"cre.gpu.r57.extended-inet-frontier/1","uart_bytes":len(raw),"uart_sha256":f["uart_sha256"],"first_fault":lines[first] if first<len(lines) else None,"first_boot_initcalls_entered":sum(calls.values()),"first_boot_initcalls_returned":sum(returns.values()),"first_boot_unpaired":dict(calls-returns),"inet_return_lines":[l for l in lines[:end] if "initcall inet_init+" in l and "returned" in l],"i2c_return_lines":[l for l in lines[:end] if "initcall tegra_i2c_init_driver+" in l and "returned" in l],"samples":samples,"last_uart_lines":lines[-30:],"actual_pid1_observed":d["actual_source_pid1_observed"],"watchdog_changed":False,"randomness_changed":False,"root_cause_confirmed":False,"driver_initialized":False}
(e/"inet-frontier.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("EXTENDED_NATIVE_INET_FRONTIER",json.dumps(r,sort_keys=True))
assert r["i2c_return_lines"],"Did not reproduce prior native I2C recovery"
