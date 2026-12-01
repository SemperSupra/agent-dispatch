#!/usr/bin/env python3
"""Derive a diagnostic FDT with independently checked initrd and EL3 placement.
Only exact public source-built artifacts. No source or original DTB mutation.
"""
import hashlib,json,os,pathlib,re,struct,subprocess
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37"
e=t/"evidence"
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
original=root/"original/payload/board.dtb"
kernel=root/"original/payload/Image"
initrd=root/"staged/gpu-stage-initramfs.cpio.gz"
assert sha(original)=="15824aaf873c1fa7c5bf76bad0b18c277af79a2b7377344af4d179863b35adcd"
assert sha(kernel)=="f9ec0db60be5a3be51cbbfaf70aa8ce592442530198a48cf90b9101175a516b5"
assert sha(initrd)=="507b009e577064b987a8ed83d05408498adf0235b660a3ef4f4f1d161fad1a0c"
assert initrd.stat().st_size==25743608
def get(path,node,prop,kind="x",optional=False):
    r=subprocess.run(["fdtget","-t",kind,str(path),node,prop],capture_output=True,text=True,timeout=10)
    if r.returncode:
        if optional:return None
        raise RuntimeError(r.stderr)
    return r.stdout.strip()
def children(path,node):
    return subprocess.check_output(["fdtget","-l",str(path),node],text=True,timeout=10).splitlines()
def integer_cells(s):
    v=0
    for x in s:v=(v<<32)|int(x,16)
    return v
def ranges(path,node,ac,sc):
    prop=get(path,node,"reg",optional=True)
    if prop is None:return []
    data=prop.split()
    assert len(data)%(ac+sc)==0
    result=[]
    for i in range(0,len(data),ac+sc):
        start=integer_cells(data[i:i+ac]);size=integer_cells(data[i+ac:i+ac+sc])
        if size:result.append((start,start+size,node))
    return result
ac=int(get(original,"/","#address-cells"),16);sc=int(get(original,"/","#size-cells"),16)
assert ac==sc==2
dram=ranges(original,"/memory@80000000",ac,sc)
assert any(x==0x80000000 and y==0x100000000 for x,y,_ in dram),dram
def memrsv(blob):
    h=list(struct.unpack_from(">10I",blob))
    assert h[0]==0xd00dfeed and h[1]==len(blob)
    pos=h[4]
    assert pos%8==0 and 40<=pos<h[2]<len(blob)
    out=[]
    while pos+16<=h[2]:
        start,size=struct.unpack_from(">QQ",blob,pos)
        if start==size==0:return out,pos,h
        assert size>0 and start+size<=1<<64
        out.append((start,start+size,"FDT memreserve"))
        pos+=16
    raise ValueError("unbounded FDT reserve map")
old_res,_,_=memrsv(original.read_bytes())
reserved=list(old_res)
if "reserved-memory" in children(original,"/"):
    ac2=int(get(original,"/reserved-memory","#address-cells"),16)
    sc2=int(get(original,"/reserved-memory","#size-cells"),16)
    for n in children(original,"/reserved-memory"):
        reserved+=ranges(original,"/reserved-memory/"+n,ac2,sc2)
with kernel.open("rb") as f:header=f.read(64)
assert header[0x38:0x3c]==b"ARM\x64"
assert struct.unpack_from("<Q",header,8)[0]==0x80000
extent=max(kernel.stat().st_size,struct.unpack_from("<Q",header,16)[0])
assert 0<extent<=0x4000000
fixed=[(0x80010000,0x80011000,"trampoline"),(0x80030000,0x80031000,"profiler"),(0x80080000,0x80080000+extent,"kernel"),(0x88000000,0x88200000,"DTB max"),(0xff800000,0xffc00000,"TF-A TZDRAM")]
def overlap(a,b):return max(a[0],b[0])<min(a[1],b[1])
assert all(not overlap(a,b) for i,a in enumerate(fixed) for b in fixed[i+1:])
size=initrd.stat().st_size
candidates=[x for x in range(0x90000000,0xbe000000,0x02000000) if x+size<=0xc0000000 and not any(overlap((x,x+size,"initrd"),r) for r in fixed+reserved)]
assert candidates,"no non-overlapping initrd placement inside first GiB"
start=candidates[0];end=start+size
dtb=t/"diagnostic.dtb"
dtb.write_bytes(original.read_bytes())
oldargs=get(original,"/chosen","bootargs",kind="s",optional=True) or ""
assert not re.search(r"\brdinit=",oldargs),"existing conflicting rdinit"
args=oldargs+" keep_bootcon nokaslr initcall_debug ignore_loglevel rdinit=/init"
subprocess.run(["fdtput","-t","s",str(dtb),"/chosen","bootargs",args],check=True)
for prop,value in (("linux,initrd-start",start),("linux,initrd-end",end)):
    subprocess.run(["fdtput","-t","x",str(dtb),"/chosen",prop,"0",hex(value)[2:]],check=True)
assert integer_cells(get(dtb,"/chosen","linux,initrd-start").split())==start
assert integer_cells(get(dtb,"/chosen","linux,initrd-end").split())==end
b=dtb.read_bytes()
rsv,pos,h=memrsv(b)
assert [(x,y) for x,y,_ in rsv]==[(x,y) for x,y,_ in old_res]
if not any(x<=0xff800000 and y>=0xffc00000 for x,y,_ in rsv):
    assert h[2]>=pos+16 and h[3]>=pos+16
    b=b[:pos]+struct.pack(">QQ",0xff800000,0x400000)+b[pos:]
    h[1]+=16;h[2]+=16;h[3]+=16
    b=struct.pack(">10I",*h)+b[40:]
    dtb.write_bytes(b)
final,_,_=memrsv(dtb.read_bytes())
assert any(x<=0xff800000 and y>=0xffc00000 for x,y,_ in final)
assert all((x,y) in [(a,b) for a,b,_ in final] for x,y,_ in old_res)
def dts(p):return subprocess.check_output(["dtc","-q","-I","dtb","-O","dts","-s",str(p)],text=True,timeout=20)
def other(s):return "\n".join(l for l in s.splitlines() if not re.match(r"^\s*(/memreserve/|bootargs\s*=|linux,initrd-(start|end)\s*=)",l))
assert other(dts(original))==other(dts(dtb)),"unexpected FDT changes"
assert sha(original)=="15824aaf873c1fa7c5bf76bad0b18c277af79a2b7377344af4d179863b35adcd"
r={"schema":"cre.gpu.r37.verified-placement/1","kernel_sha256":sha(kernel),"original_dtb_sha256":sha(original),"derived_dtb_sha256":sha(dtb),"initrd_sha256":sha(initrd),"initrd_start":start,"initrd_end":end,"fixed_ranges":fixed,"original_static_reservations":reserved,"final_fdt_reservations":final,"tf_a_region_reserved":True,"derived_only_bootargs_initrd_and_memreserve":True,"no_initrd_overlap":True}
(e/"placement.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
(e/"diagnostic.dtb").write_bytes(dtb.read_bytes())
print("NATIVE_TFA_LINUX_PLACEMENT",json.dumps(r,sort_keys=True))
