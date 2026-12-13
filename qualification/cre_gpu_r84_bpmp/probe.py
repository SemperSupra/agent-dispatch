#!/usr/bin/env python3
"""Actual original ARM7 observation in the exact retained public QEMU model.
No physical device or vendor firmware. Only diagnostic IRAM writes.
"""
import hashlib
import io
import json
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

PIN="45eb136495d9da97f07964763bf60bb26b966ec25ed3978509147466cfaa89e4"
ELF="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
REV="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
PMC=(0x7000e438,0x7000e42c)
RESULT=(0x40011000,0x40011004,0x40011008)
GUARDS=(0x40010ffc,0x4001100c)
MARKER=0x52383442
GUARD=0xa5a5a5a5
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def source(root):
    paths={
      "pmc.c":("hw/arm/tegra2/apb/pmc/pmc.c","77a237f9863ad4422cfe9598c8ac41f39efdd4ba"),
      "pmc.h":("hw/arm/tegra2/apb/pmc/pmc.h","dc584af5ba074ffdb189fd17963ba89d53714a5f"),
      "iomap.h":("hw/arm/tegra2/include/iomap.h","05cc2e0341c2cf514bf0a78c6de1b09a62a73c58"),
      "tegrax1.c":("hw/arm/tegra2/tegrax1.c","f31c03fb8a9eadddc16139302bcfd732458a19fd"),
    }
    text={}
    for name,(path,pin) in paths.items():
        out=root/(name+".source")
        subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",
                        "https://raw.githubusercontent.com/yellows8/tegra_qemu/"+REV+"/"+path,"-o",str(out)],check=True)
        b=out.read_bytes()
        need(hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()==pin,"source pin")
        text[name]=b.decode()
        out.unlink()
    need(re.search(r"#define\s+TEGRA_PMC_BASE\s+0x7000E400",text["iomap.h"]),"PMC base")
    for name,val in (("PWRGATE_STATUS_OFFSET","0x38"),("CLAMP_STATUS_OFFSET","0x2C")):
        need(re.search(r"#define\s+"+name+r"\s+"+val,text["pmc.h"]),"offset")
        need("case "+name+":" in text["pmc.c"],"read path")
    need('"tegra.cop-APB", sysmem' in text["tegrax1.c"] and '"tegra.cop-IRAM", sysmem' in text["tegrax1.c"],"BPMP address alias")
    return {k:v[1] for k,v in paths.items()}
def hydrate(path,root):
    b=path.read_bytes();need(len(b)==6699776 and sha(b)==PIN,"archive pin")
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        need(len(z.namelist())==len(set(z.namelist())) and z.testzip() is None,"archive CRC")
        matches=[n for n in z.namelist() if pathlib.PurePosixPath(n).name=="tegra-qemu-system-aarch64"]
        need(len(matches)==1,"executable member")
        x=z.read(matches[0])
    observed={"archive_sha256":sha(b),"archive_bytes":len(b),"member":matches[0],
              "member_bytes":len(x),"member_sha256":sha(x),"elf_magic_hex":x[:4].hex(),
              "expected_member_sha256":ELF}
    print("R84_ARTIFACT_IDENTITY",json.dumps(observed,sort_keys=True),flush=True)
    need(len(x)==33111224 and sha(x)==ELF,"executable digest/size pin")
    need(x[:4].hex()=="7f454c46","executable magic pin")
    p=root/"tegra-qemu-system-aarch64";p.write_bytes(x);p.chmod(0o700)
    return p
def connect(path,proc):
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        need(proc.poll() is None,"process exited before connection")
        s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(4)
        try:
            s.connect(str(path));return s
        except OSError:
            s.close();time.sleep(.03)
    raise ValueError("socket unavailable")

def arm(root,qemu,fw,mode):
    out=root/mode;out.mkdir()
    with tempfile.TemporaryDirectory(prefix="r84-") as tmp:
        qmp=pathlib.Path(tmp)/"m";qtest=pathlib.Path(tmp)/"t"
        trace=out/"tcg.txt"
        argv=[str(qemu),"-machine","tegrax1","-m","1024","-S",
              "-audio","driver=none","-nodefaults","-display","none","-monitor","none","-serial","none",
              "-no-reboot","-d","in_asm","-dfilter","0x40010000+0x1000","-D",str(trace),
              "-qmp",f"unix:{qmp},server=on,wait=off","-qtest",f"unix:{qtest},server=on,wait=off"]
        if mode!="omitted":argv.extend(("-bootloader",str(fw)))
        events=[];p=None;sockets=[]
        with (out/"stderr.txt").open("wb") as err,(out/"stdout.txt").open("wb") as stdout:
            try:
                p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=err)
                ms=connect(qmp,p);sockets.append(ms);mf=ms.makefile("rb")
                ts=connect(qtest,p);sockets.append(ts);tf=ts.makefile("rb")
                def recv(f,channel):
                    b=f.readline(65537)
                    need(b.endswith(b"\n") and len(b)<=65536,"bounded complete reply")
                    s=b.decode().strip();events.append({"channel":channel,"rx":s});return s
                greeting=json.loads(recv(mf,"qmp"));need("QMP" in greeting,"QMP greeting")
                nextid=0
                def m(command):
                    nonlocal nextid
                    nextid+=1
                    msg=json.dumps({"execute":command,"id":nextid},separators=(",",":"))
                    events.append({"channel":"qmp","tx":msg});ms.sendall(msg.encode()+b"\n")
                    for _ in range(32):
                        res=json.loads(recv(mf,"qmp"))
                        if "event" in res:continue
                        need(res.get("id")==nextid and "return" in res,"QMP response")
                        return res["return"]
                    raise ValueError("QMP event bound")
                def t(command):
                    events.append({"channel":"qtest","tx":command});ts.sendall(command.encode()+b"\n")
                    s=recv(tf,"qtest");need(s=="OK" or s.startswith("OK "),"QTest result")
                    return s
                def rd(a):
                    v=t(f"readl 0x{a:08x}")
                    need(re.fullmatch(r"OK 0x[0-9a-fA-F]+",v),"read word")
                    value=int(v[3:],16);need(0<=value<1<<32,"word width")
                    return value
                def snap():return [rd(a) for a in PMC]
                m("qmp_capabilities")
                need(m("query-status")["running"] is False,"initial pause")
                for a in GUARDS:t(f"writel 0x{a:08x} 0x{GUARD:08x}")
                before=snap()
                initial=[rd(a) for a in RESULT]
                need(initial==[0,0,0],"initial scratch")
                if mode.startswith("running"):
                    m("cont")
                    for _ in range(80):
                        if rd(RESULT[2])==MARKER:break
                        time.sleep(.025)
                    else:raise ValueError("no BPMP completion marker")
                    m("stop")
                need(m("query-status")["running"] is False,"terminal pause")
                after=snap();observed=[rd(a) for a in RESULT]
                guards=[rd(a) for a in GUARDS]
                need(guards==[GUARD,GUARD],"guard change")
                need(before==after,"PMC observation changed during fixture")
                if mode.startswith("running"):
                    need(observed==before+[MARKER],"BPMP and QTest PMC disagreement")
                else:need(observed==[0,0,0],"unexpected stopped effect")
            finally:
                for s in sockets:s.close()
                if p is not None:
                    if p.poll() is None:p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
                (out/"wire.json").write_text(json.dumps(events,indent=2)+"\n")
        need(p.returncode==0,"process terminal exit")
        need(trace.exists() and trace.stat().st_size<=1000000,"trace bound")
        raw=trace.read_text()
        entry=bool(re.search(r"(?i)0x0*40010000\b",raw))
        need(entry==mode.startswith("running"),"translation and execution correlation")
        result={"mode":mode,"pmc_before":before,"pmc_after":after,"scratch":observed,
                "guards":guards,"entry_translated":entry,"exit":p.returncode,
                "wire_sha256":sha((out/"wire.json").read_bytes()),"trace_sha256":sha(trace.read_bytes()),
                "qtest_and_tcg_same_owned_child":True,"independent_physical_vantage":False}
        (out/"result.json").write_text(json.dumps(result,indent=2)+"\n")
        print("R84_BPMP_ARM",json.dumps(result,sort_keys=True))
        return result

def main():
    archive,fw,root=map(lambda x:pathlib.Path(x).resolve(),sys.argv[1:])
    root.mkdir(exist_ok=True,parents=True)
    b=fw.read_bytes();need(36<=len(b)<=256 and struct.pack("<I",MARKER) in b,"original witness shape")
    pins=source(root)
    with tempfile.TemporaryDirectory(prefix="r84-binary-") as d:
        qemu=hydrate(archive,pathlib.Path(d))
        results=[arm(root,qemu,fw,m) for m in ("stopped","omitted","running-a","running-b")]
    out={"classification":"PASS","scope":"original synthetic ARM7 BPMP reads modeled PMC and independently observed IRAM",
         "source_pins":pins,"emulator_sha256":ELF,"original_witness_sha256":sha(b),"arms":results,
         "actual_vendor_firmware":False,"physical_hardware":False,"controller_writes":False,
         "core_cycle_accuracy":False,"native_r75":"NOT_RUN","production_admission":False}
    (root/"result.json").write_text(json.dumps(out,indent=2)+"\n")
    print("R84_BPMP",json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
