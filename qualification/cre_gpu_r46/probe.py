#!/usr/bin/env python3
"""Read ordinary calibration and PMC power state in a disposable native fixture."""
import hashlib,json,os,pathlib,re,subprocess,types
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r46";e=t/"evidence"
p=root/"qualification/cre_gpu_r35/probe.py"
assert subprocess.check_output(["git","hash-object",str(p)],text=True).strip()=="a3db644b6b42d1ec3f1def63e9f6d25fbbfe4089"
ns={"__name__":"r46_readonly","__file__":str(p)}
exec(compile(p.read_text(),str(p),"exec"),ns)
x=types.SimpleNamespace(tmp=t,qemu=root/"replay/tegra-qemu-system-aarch64",bl31=root/"monitor/payload/bl31.bin")
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(x.qemu)=="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
assert sha(x.bl31)=="f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe"
out=e/"native";out.mkdir()
rows={}
for mode in ("full","no_car","no_branch"):
    a=ns["run"](x,mode,out)
    w=a["samples"][-1]["words"]
    row={"mode":mode,"trampoline_entered":w[0]==0x54464131,"bl33_entered":w[2]==0x424c3333,"bl33_currentel":w[3],"calibration_read_completed":w[7]==0x43414c31,"power_status_query_returned":w[10]==0x504d4331,"uart_bytes":a["uart_bytes"],"uart_sha256":a["uart_sha256"],"samples":a["samples"],"last_uart_lines":a["last_uart_lines"]}
    if row["calibration_read_completed"]:
        row["ordinary_calibration"]={"cpu_speedo_0":w[4],"gpu_speedo_cpu_2":w[5],"soc_speedo_0":w[6]}
    if row["power_status_query_returned"]:
        row["pmc_read_status"]=w[8]
        row["pmc_power_status_raw"]=w[9] if w[8]==0 else None
    rows[mode]=row
    print("PLATFORM_WARNING_NATIVE_PROFILE",mode,json.dumps({k:v for k,v in row.items() if k!="samples"},sort_keys=True))
assert rows["full"]["trampoline_entered"] and rows["no_branch"]["trampoline_entered"] and not rows["no_car"]["trampoline_entered"]
assert all(not rows[v]["bl33_entered"] and rows[v]["uart_bytes"]==0 for v in ("no_car","no_branch"))
f=rows["full"]
assert f["bl33_entered"] and f["bl33_currentel"]==8
raw=(root/"comparison/native/full-uart.txt").read_bytes()
assert hashlib.sha256(raw).hexdigest()=="01ba52d6bef2c8aa97bc356e5197c3f2b3d59d4e5c202da4ab9b03b3a2decb47"
lines=raw.decode(errors="replace").splitlines()
warning=[{"line":i+1,"text":l} for i,l in enumerate(lines) if "speedo value not fused" in l or "refcount and status mismatch" in l]
assert any("speedo value not fused" in w["text"] for w in warning)
assert any("refcount and status mismatch" in w["text"] for w in warning)
complete=f["calibration_read_completed"] and f["power_status_query_returned"] and f["pmc_read_status"]==0
r={"schema":"cre.gpu.r46.native-platform-warning-census/1","profiles":rows,"observed_prior_linux_warnings":warning,"read_only_calibration_and_power_status_completed":complete,"calibration_zero_fields":[k for k,v in f.get("ordinary_calibration",{}).items() if v==0],"linux_powergate_refcount_observed":False,"physical_speedo_fidelity":False,"root_cause_confirmed":False,"driver_initialized":False}
(out/"receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("NATIVE_PLATFORM_WARNING_CENSUS",json.dumps({k:v for k,v in r.items() if k!="profiles"},sort_keys=True))
assert complete,"Native calibration/PMC read did not complete"
