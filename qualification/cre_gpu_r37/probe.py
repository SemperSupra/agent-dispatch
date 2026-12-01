#!/usr/bin/env python3
"""Use exact R35 run primitive with changed artifact loaders; no module load."""
import hashlib,json,os,pathlib,subprocess,types
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37"
e=t/"evidence"
p=e/"placement.json"
layout=json.loads(p.read_text())
assert layout["tf_a_region_reserved"] and layout["no_initrd_overlap"]
donor=root/"qualification/cre_gpu_r35/probe.py"
assert subprocess.check_output(["git","hash-object",str(donor)],text=True).strip()=="a3db644b6b42d1ec3f1def63e9f6d25fbbfe4089"
s=donor.read_text()
a='for path,addr in [(tr,0x80010000),(a.tmp/"bl33.bin",0x80020000),(a.tmp/"params.bin",0xff880000),(a.bl31,0xff800000)]:'
b='for path,addr in [(tr,0x80010000),(a.kernel,0x80080000),(a.dtb,0x88000000),(a.initrd,a.initrd_start),(a.tmp/"params.bin",0xff880000),(a.bl31,0xff800000)]:'
assert s.count(a)==1
s=s.replace(a,b)
a='(.2,.6,1.4,3.0,5.0,8.0) if mode=="full"'
assert s.count(a)==1
s=s.replace(a,'(.2,.6,1.4,3.0,5.0,8.0,10.0,20.0,20.0) if mode=="full"')
(e/"derived-r35-run.py").write_text(s)
ns={"__name__":"r35_derived","__file__":str(donor)}
exec(compile(s,str(donor),"exec"),ns)
x=types.SimpleNamespace(tmp=t,qemu=root/"replay/tegra-qemu-system-aarch64",bl31=root/"monitor/payload/bl31.bin",kernel=root/"original/payload/Image",dtb=t/"diagnostic.dtb",initrd=root/"staged/gpu-stage-initramfs.cpio.gz",initrd_start=layout["initrd_start"])
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(x.qemu)=="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
assert sha(x.bl31)=="8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3"
assert sha(x.kernel)==layout["kernel_sha256"] and sha(x.dtb)==layout["derived_dtb_sha256"] and sha(x.initrd)==layout["initrd_sha256"]
out=e/"native";out.mkdir()
rows={}
for mode in ("full","no_car","no_branch"):
    result=ns["run"](x,mode,out)
    raw=(out/f"{mode}-uart.txt").read_bytes()
    text=raw.decode(errors="replace")
    result["trampoline_entered"]=any(z["words"][0]==0x54464131 for z in result["samples"])
    result["bl31_exit_to_kernel_observed"]="Preparing for EL3 exit to normal world" in text and "Entry point address = 0x80080000" in text
    result["linux_version_observed"]="Linux version 4.9." in text
    result["pid1_marker_observed"]="JFL source-controlled PID1 jfl-mvp-r12 (arm64) online" in text
    result["pid1_schema_observed"]='"schema":"cre.jfl.source-controlled-initramfs/1"' in text
    result["first_fault"]=next((l for l in text.splitlines() if any(k in l for k in ("Kernel panic","Internal error: Oops","kernel BUG at","Unable to handle"))),None)
    rows[mode]=result
    print("SOURCE_TFA_LINUX_PROFILE",mode,json.dumps({k:v for k,v in result.items() if k!="samples"},sort_keys=True))
assert rows["full"]["trampoline_entered"] and rows["no_branch"]["trampoline_entered"] and not rows["no_car"]["trampoline_entered"]
assert all(not rows[v]["uart_bytes"] and not rows[v]["linux_version_observed"] for v in ("no_car","no_branch"))
f=rows["full"]
qualified=f["bl31_exit_to_kernel_observed"] and f["linux_version_observed"]
pid1=qualified and f["pid1_marker_observed"] and f["pid1_schema_observed"]
r={"schema":"cre.gpu.r37.native-tfa-linux-staged-initramfs/1","profiles":rows,"actual_tf_a_to_original_linux_entry":qualified,"actual_source_pid1_observed":pid1,"actual_module_load_attempted_by_harness":False,"driver_initialized":False,"stock_tos":False,"physical_jetson_qualified":False}
(out/"receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print("SOURCE_TFA_LINUX_NATIVE_FRONTIER",json.dumps({k:v for k,v in r.items() if k!="profiles"},sort_keys=True))
assert f["bl31_exit_to_kernel_observed"],"No independently observed BL31 exit to original Linux"
