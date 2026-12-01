#!/usr/bin/env python3
"""Actual native ordinary BOOT0 read, no physical access or GPU writes."""
import hashlib,json,os,pathlib,re,subprocess,types
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r58";e=t/"evidence"
p=root/"qualification/cre_gpu_r35/probe.py"
assert subprocess.check_output(["git","hash-object",str(p)],text=True).strip()=="a3db644b6b42d1ec3f1def63e9f6d25fbbfe4089"
ns={"__name__":"r58","__file__":str(p)}
exec(compile(p.read_text(),str(p),"exec"),ns)
x=types.SimpleNamespace(tmp=t,qemu=root/"replay/tegra-qemu-system-aarch64",bl31=root/"monitor/payload/bl31.bin")
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
expected={"baseline":"41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e","corrected":"bccaf9ab2b817e27d103b10a1321929b9d1d7416db1b0a2982d98113eef1d9a9"}[os.environ["PROFILE"]]
assert sha(x.qemu)==expected and sha(x.bl31)=="f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe"
out=e/"native";out.mkdir()
rows={}
for mode in ("full","no_car","no_branch"):
    a=ns["run"](x,mode,out)
    w=a["samples"][-1]["words"]
    row={"mode":mode,"trampoline_entered":w[0]==0x54464131,"bl33_entered":w[2]==0x424c3333,"bl33_currentel":w[3],"identity_read_completed":w[6]==0x47505531,"uart_bytes":a["uart_bytes"],"uart_sha256":a["uart_sha256"],"samples":a["samples"]}
    if row["identity_read_completed"]:row["boot0_reads"]=[w[4],w[5]]
    rows[mode]=row
assert rows["full"]["trampoline_entered"] and rows["no_branch"]["trampoline_entered"] and not rows["no_car"]["trampoline_entered"]
assert all(not rows[v]["bl33_entered"] and not rows[v]["identity_read_completed"] and rows[v]["uart_bytes"]==0 for v in ("no_car","no_branch"))
f=rows["full"]
assert f["bl33_entered"] and f["bl33_currentel"]==8 and f["identity_read_completed"]
assert f["boot0_reads"]==[0x12b000a1]*2
# Decode via exact original source-defined field shifts and masks.
h=(t/"hw_mc.h").read_text()
assert re.search(r"mc_boot_0_r\(void\)\s*\{\s*return 0x00000000U;",h)
v=f["boot0_reads"][0];fields={}
for k in ("architecture","implementation","major_revision","minor_revision"):
    m=re.search(r"mc_boot_0_"+k+r"_v\(u32 r\)\s*\{\s*return \(r >> (\d+)U\) & (0x[0-9a-f]+)U;",h)
    assert m,k
    fields[k]=(v>>int(m[1]))&int(m[2],16)
r={"schema":"cre.gpu.r58.native-gpu-boot0/1","profile":os.environ["PROFILE"],"emulator_sha256":expected,"actual_guest_boot0_readback":hex(v),"decoded_original_driver_fields":fields,"negative_controls":2,"gpu_writes":False,"physical_identity_qualified":False,"driver_initialized":False,"rendering_qualified":False,"profiles":rows}
(out/"receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("NATIVE_GPU_BOOT0",json.dumps({k:v for k,v in r.items() if k!="profiles"},sort_keys=True))
