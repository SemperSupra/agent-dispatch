#!/usr/bin/env python3
"""Extend the pinned R84 read-only BPMP harness in a disposable process.
Only original synthetic ARM7 witness and exact previously qualified QEMU.
No controller writes, physical device, vendor firmware or production admission.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys

def need(ok,message):
    if not ok: raise ValueError(message)
def blob(b):
    return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
prior,archive,witness,root=map(lambda x:pathlib.Path(x).resolve(),sys.argv[1:])
raw=prior.read_bytes()
need(blob(raw)=="33300f32ba7366e74a866c0688df595222196f22","exact R84 probe blob")
s=raw.decode()
# Exact, unique scratch-only changes to the previously qualified probe.
changes=[
 ("PMC=(0x7000e438,0x7000e42c)",
  "PMC=(0x7000e438,0x7000e42c,0x60006004,0x60006008,0x6000600c,0x60006010,0x60006014,0x60006018)"),
 ("RESULT=(0x40011000,0x40011004,0x40011008)",
  "RESULT=tuple(0x40011000+4*i for i in range(9))"),
 ("GUARDS=(0x40010ffc,0x4001100c)","GUARDS=(0x40010ffc,0x40011024)"),
 ("MARKER=0x52383442","MARKER=0x52383542"),
 ("initial==[0,0,0]","initial==[0]*len(RESULT)"),
 ("rd(RESULT[2])","rd(RESULT[-1])"),
 ("observed==[0,0,0]","observed==[0]*len(RESULT)"),
 ('"pmc_before":before,"pmc_after":after','"registers_before":before,"registers_after":after'),
 ("PMC observation changed during fixture","CAR/PMC observation changed during fixture"),
 ("BPMP and QTest PMC disagreement","BPMP and QTest CAR/PMC disagreement"),
 ("original synthetic ARM7 BPMP reads modeled PMC and independently observed IRAM",
  "original synthetic ARM7 BPMP reads modeled CAR and PMC; independently observed IRAM"),
]
for a,b in changes:
    need(s.count(a)==1,"unique R84 adaptation: "+a)
    s=s.replace(a,b,1)
ns={"__name__":"r85_pinned_probe","__file__":str(prior)}
exec(compile(s,str(prior),"exec"),ns)
old_source=ns["source"]
def source(out):
    pins=old_source(out)
    paths={
      "car.c":("hw/arm/tegra2/ppsb/car/car.c","26edcb69b2a7da98d18b133d242e444cf60626e6"),
      "car.h":("hw/arm/tegra2/ppsb/car/car.h","a8948532455eab4219662fc016dee83dfa9102ba"),
      "iomap.h":("hw/arm/tegra2/include/iomap.h","05cc2e0341c2cf514bf0a78c6de1b09a62a73c58"),
    }
    texts={}
    for name,(path,pin) in paths.items():
        p=out/(name+".source")
        subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",
                        "https://raw.githubusercontent.com/yellows8/tegra_qemu/"+ns["REV"]+"/"+path,"-o",str(p)],check=True)
        b=p.read_bytes()
        need(blob(b)==pin,"source pin "+name)
        texts[name]=b.decode()
        p.unlink()
        pins[name]=pin
    need(re.search(r"#define\s+TEGRA_CLK_RESET_BASE\s+0x60006000\b",texts["iomap.h"]),"CAR base")
    for group,offsets in (("RST_DEVICES",(4,8,12)),("CLK_OUT_ENB",(16,20,24))):
        for bank,off in zip("LHU",offsets):
            key=group+"_"+bank
            m=re.search(r"#define\s+"+key+r"_OFFSET\s+(0x[0-9a-fA-F]+)\b",texts["car.h"])
            need(m and int(m[1],16)==off,"CAR offset "+key)
            need(re.search(r"case "+key+r"_OFFSET:\s+ret = s->"+key.lower()+r"\.reg32;\s+break;",texts["car.c"]),
                 "CAR direct read "+key)
    return pins
ns["source"]=source
old_hydrate=ns["hydrate"]
def hydrate(path,out):
    exe=old_hydrate(path,out)
    host=subprocess.check_output(["getconf","GNU_LIBC_VERSION"],text=True).strip()
    version_info=subprocess.check_output(["readelf","-VW",str(exe)],text=True)
    required=sorted({tuple(map(int,m.split("."))) for m in re.findall(r"Name: GLIBC_(\d+\.\d+(?:\.\d+)?)",version_info)})
    need(required and host.startswith("glibc "),"host/ELF version evidence")
    have=tuple(map(int,host.split()[1].split(".")))
    need(have>=max(required),"host glibc below direct ELF requirements")
    (root/"abi-preflight.json").write_text(json.dumps({
        "host":host,"direct_glibc_requirements":[".".join(map(str,v)) for v in required],
        "max_direct_requirement":".".join(map(str,max(required))),"elf_sha256":ns["ELF"],
        "note":"version preflight only; actual process launch separately observed"},indent=2)+"\n")
    return exe
ns["hydrate"]=hydrate
sys.argv=[str(prior),str(archive),str(witness),str(root)]
ns["main"]()
result=json.loads((root/"result.json").read_text())
need(result["classification"]=="PASS" and len(result["arms"])==4,"completed native arms")
labels=["PMC powergate","PMC clamp","CAR reset L","CAR reset H","CAR reset U",
        "CAR clock L","CAR clock H","CAR clock U"]
addresses=list(ns["PMC"])
# Separate receipt reducer: correlate the two reads and scratch, and record
# actual register values without assuming defaults or physical dependencies.
for a in result["arms"]:
    before=a["registers_before"];after=a["registers_after"]
    need(len(before)==8 and before==after,"read vector")
    expected=before+[ns["MARKER"]] if a["mode"].startswith("running") else [0]*9
    need(a["scratch"]==expected and a["guards"]==[ns["GUARD"]]*2,"independent receipt check")
    a["observations"]=[{"name":n,"address":hex(p),"value":hex(v)} for n,p,v in zip(labels,addresses,before)]
    wire=(root/a["mode"]/"wire.json").read_bytes()
    need(hashlib.sha256(wire).hexdigest()==a["wire_sha256"],"wire custody")
    pairs=[];pending=None
    for event in json.loads(wire):
        if event["channel"]!="qtest":continue
        if "tx" in event:
            need(pending is None,"single in-flight QTest")
            pending=event["tx"]
        else:
            need(pending is not None,"QTest response pairing")
            pairs.append((pending,event["rx"]));pending=None
    need(pending is None,"terminal QTest pairing")
    for addr,val in zip(addresses,before):
        observed=[int(r[3:],16) for cmd,r in pairs if cmd==f"readl 0x{addr:08x}"]
        need(observed==[val,val],"two external register observations")
    for addr,val in zip(ns["RESULT"],expected):
        seen=[int(r[3:],16) for cmd,r in pairs if cmd==f"readl 0x{addr:08x}"]
        need(seen[0]==0 and seen[-1]==val,"scratch readback")
    writes=[cmd for cmd,_ in pairs if cmd.startswith("writel ")]
    need(writes==[f"writel 0x{addr:08x} 0x{ns['GUARD']:08x}" for addr in ns["GUARDS"]],"only guard writes")
    a["qtest_exchanges"]=len(pairs)
result["controller_registers_observed"]=8
result["adapter_original_blob"]=blob(raw)
result["dependency_causation"]="NOT_TESTED_READ_ONLY"
result["physical_equivalence"]=False
(root/"result.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print("R85_BPMP",json.dumps(result,sort_keys=True))
