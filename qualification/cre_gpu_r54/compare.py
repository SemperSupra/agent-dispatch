#!/usr/bin/env python3
"""Compare retained R50 baseline to new R53 native binary with identical guest."""
import collections,hashlib,json,os,pathlib,re
e=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37/evidence"
p=e/"native"
base=pathlib.Path("baseline/native")
def sha(b):return hashlib.sha256(b).hexdigest()
def profile(path):
    raw=(path/"full-uart.txt").read_bytes()
    receipt=json.loads((path/"receipt.json").read_text())
    assert receipt["actual_tf_a_to_original_linux_entry"]
    assert sha(raw)==receipt["profiles"]["full"]["uart_sha256"]
    assert all(not (path/f"{v}-uart.txt").read_bytes() for v in ("no_car","no_branch"))
    lines=raw.decode(errors="replace").splitlines()
    starts=[i for i,l in enumerate(lines) if "Linux version 4.9." in l]
    assert starts
    first_fault=next((i for i,l in enumerate(lines) if any(s in l for s in ("Kernel panic - not syncing:","Internal error: Oops","kernel BUG at","Unable to handle"))),len(lines))
    end=min(first_fault,starts[1] if len(starts)>1 else len(lines))
    first=lines[:end]
    calls=collections.Counter();returns=collections.Counter();entries=[];completed=[]
    for l in first:
        m=re.search(r"calling\s+(\S+)\s+@\s+(\d+)",l)
        if m:calls[m[1]]+=1;entries.append(l)
        m=re.search(r"initcall\s+(\S+)\s+returned\s+(-?\d+)",l)
        if m:returns[m[1]]+=1;completed.append(l)
    i2c_return=[l for l in completed if "tegra_i2c_init_driver+" in l]
    data=(path/"full-qemu-debug.log").read_bytes()
    assert len(data)<=32*1024*1024
    log=[l for l in data.decode(errors="replace").splitlines() if l.startswith("tegra_i2c:")]
    updates=[]
    for l in log:
        m=re.search(r"update 0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)",l)
        if m:updates.append((int(m[1],16),int(m[2],16)))
    assert all(not re.search(r"I2C start at", (path/f"{v}-qemu-debug.log").read_text(errors="replace")) for v in ("no_car","no_branch"))
    return {"uart_bytes":len(raw),"uart_sha256":sha(raw),"boot_markers":len(starts),"first_fault":lines[first_fault] if first_fault<len(lines) else None,"first_boot_entered":sum(calls.values()),"first_boot_returned":sum(returns.values()),"last_initcalls":entries[-12:],"last_returns":completed[-12:],"i2c_init_return_lines":i2c_return,"first_boot_unpaired":dict(calls-returns),"model_log_sha256":sha(data),"i2c_log_lines":len(log),"bus_starts":[l for l in log if "I2C start at" in l][:60],"all_complete_status_observed":any(x&0x40 for x,m in updates),"all_complete_enabled_observed":any(x&m&0x40 for x,m in updates),"all_complete_update_count":sum(bool(x&0x40) for x,m in updates),"pid1_marker_before_first_fault":any("JFL source-controlled PID1 jfl-mvp-r12 (arm64) online" in l for l in first),"pid1_schema_before_first_fault":any('"schema":"cre.jfl.source-controlled-initramfs/1"' in l for l in first),"last_uart_lines":lines[-30:]}
a=profile(base);b=profile(p)
assert a["model_log_sha256"]=="68b51c1a55d27a9d28aec1d7327846740da951f4785897f8a483b98623e60e49"
assert not a["all_complete_status_observed"] and not a["i2c_init_return_lines"]
assert b["i2c_log_lines"]>0
success=any(re.search(r"returned\s+0\b",l) for l in b["i2c_init_return_lines"])
pid1=b["pid1_marker_before_first_fault"] and b["pid1_schema_before_first_fault"]
r={"schema":"cre.gpu.r54.native-completion-differential/1","baseline_run":46681635400,"candidate_build_run":46683236437,"candidate_binary_sha256":"bccaf9ab2b817e27d103b10a1321929b9d1d7416db1b0a2982d98113eef1d9a9","baseline":a,"candidate":b,"actual_terminal_completion_observed":b["all_complete_enabled_observed"],"actual_i2c_init_success_return":success,"actual_pid1_observed_before_first_fault":pid1,"same_original_guest_dtb":True,"watchdog_changed":False,"log_instance_epoch_unresolved":True,"module_loaded_by_harness":False,"driver_initialized":False,"physical_qualification":False}
(e/"completion-differential.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("NATIVE_COMPLETION_DIFFERENTIAL",json.dumps(r,sort_keys=True))
assert b["all_complete_enabled_observed"],"Candidate did not demonstrate actual enabled terminal completion"
