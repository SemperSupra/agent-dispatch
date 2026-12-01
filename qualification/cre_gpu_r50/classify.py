#!/usr/bin/env python3
import hashlib,json,os,pathlib,re,collections
e=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37/evidence"
p=e/"native"
receipt=json.loads((p/"receipt.json").read_text())
assert receipt["actual_tf_a_to_original_linux_entry"]
assert all(receipt["profiles"][k]["uart_bytes"]==0 for k in ("no_car","no_branch"))
raw=(p/"full-uart.txt").read_bytes()
assert hashlib.sha256(raw).hexdigest()==receipt["profiles"]["full"]["uart_sha256"]
lines=raw.decode(errors="replace").splitlines()
first=next((i for i,l in enumerate(lines) if "Kernel panic - not syncing:" in l),len(lines))
reboot=next((i for i,l in enumerate(lines) if i>first and "Linux version 4.9." in l),len(lines))
trace=[l for l in lines[:reboot] if " <-" in l and ("tegra_i2c" in l or "wait_for_completion_timeout" in l)]
entries=[]
stats={}
for mode in ("full","no_car","no_branch"):
    f=p/f"{mode}-qemu-debug.log"
    data=f.read_bytes()
    assert len(data)<=32*1024*1024
    i2c=[l for l in data.decode(errors="replace").splitlines() if l.startswith("tegra_i2c:")]
    counts=collections.Counter()
    starts=[]
    for n,l in enumerate(i2c,1):
        m=re.search(r"I2C start at 0x([0-9a-fA-F]+) => (-?\d+)",l)
        if m:
            starts.append({"i2c_log_index":n,"address_7bit":int(m[1],16),"model_result":int(m[2]),"line":l})
            counts["start"]+=1
        elif "READ at " in l:counts["read"]+=1
        elif "WRITE at " in l:counts["write"]+=1
        elif "update " in l:counts["interrupt_update"]+=1
    stats[mode]={"log_bytes":len(data),"log_sha256":hashlib.sha256(data).hexdigest(),"i2c_lines":len(i2c),"counts":dict(counts),"starts":starts[:100],"last_i2c_lines":i2c[-50:]}
    (e/f"{mode}-i2c-filtered.txt").write_text("\n".join(i2c)+"\n")
    # Keep raw full log for independent validation. No access to external targets.
    if mode=="full":entries=i2c
f=stats["full"]
result={"schema":"cre.gpu.r50.native-i2c-log-correlation/1","native_model_logging_observed":bool(entries),"profiles":stats,"first_guest_panic":lines[first] if first<len(lines) else None,"first_boot_guest_i2c_related_trace_count":len(trace),"last_guest_i2c_trace_lines":trace[-20:],"log_device_instance_unresolved":True,"log_guest_epoch_unresolved":True,"log_correlation_does_not_prove_exact_transaction":True,"same_guest_dtb_as_r45":True,"watchdog_changed":False,"physical_access":False,"driver_initialized":False}
(e/"native-i2c-log.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("NATIVE_I2C_MODEL_LOG",json.dumps(result,sort_keys=True))
assert f["counts"].get("start",0)>0 and f["counts"].get("interrupt_update",0)>0 and trace,"No actual native bus/IRQ and guest trace correlation"
assert all(stats[k]["counts"].get("start",0)==0 for k in ("no_car","no_branch")),"Control produced I2C starts"
