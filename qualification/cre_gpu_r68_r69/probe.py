#!/usr/bin/env python3
"""Paused native model experiments, not GPU execution or physical fidelity."""
import hashlib
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import time

OUT = pathlib.Path("evidence").resolve()
REFS = pathlib.Path("refs")
BASE = 0x57000000
RAM = 0x80010000
REG = {"mc_stall": 0x100, "mc_nonstall": 0x104, "en_stall": 0x140,
       "en_nonstall": 0x144, "mask_stall": 0x640, "mask_nonstall": 0x644,
       "fifo": 0x2100, "fifo_en0": 0x2140, "fifo_en1": 0x2144,
       "base": 0x2270, "submit": 0x2274, "engine0": 0x2284,
       "runlist": 0x2a00, "legacy": 0x2638}
def require(test, detail):
    if not test:
        raise RuntimeError(str(detail))
def write_json(name, data):
    (OUT / name).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
def function(source, name):
    m = re.search(r"\b(?:void|static inline u32)\s+" + name + r"\([^)]*\)\s*\{", source)
    require(m is not None, name)
    depth = 1
    for i in range(m.end(), len(source)):
        if source[i] == "{": depth += 1
        if source[i] == "}":
            depth -= 1
            if depth == 0: return source[m.start():i+1]
    raise RuntimeError(name)
def source_constant(source, name):
    f = function(source, name)
    m = re.search(r"return\s+(0x[0-9a-fA-F]+|\d+)U?\s*;", f)
    require(m is not None, name)
    return int(m[1], 0)

def source_contract():
    fifo = (REFS / "hw_fifo_gm20b.h").read_text()
    mc = (REFS / "hw_mc_gm20b.h").read_text()
    ram = (REFS / "hw_ram_gm20b.h").read_text()
    for key, name, src in [
        ("en_stall", "mc_intr_en_0_r", mc), ("en_nonstall", "mc_intr_en_1_r", mc),
        ("mask_stall", "mc_intr_mask_0_r", mc), ("mask_nonstall", "mc_intr_mask_1_r", mc),
        ("fifo", "fifo_intr_0_r", fifo), ("fifo_en0", "fifo_intr_en_0_r", fifo),
        ("fifo_en1", "fifo_intr_en_1_r", fifo), ("base", "fifo_runlist_base_r", fifo),
        ("submit", "fifo_runlist_r", fifo), ("runlist", "fifo_intr_runlist_r", fifo)]:
        require(source_constant(src, name) == REG[key], name)
    require("return 0x00000100U + i*4U;" in mc, "MC status layout")
    require("return 0x00002284U + i*8U;" in fifo, "engine status layout")
    require(source_constant(ram, "ram_rl_entry_size_v") == 8, "entry size")
    return {"mc_fifo": source_constant(mc, "mc_intr_pfifo_pending_f"),
            "fifo_runlist": source_constant(fifo, "fifo_intr_0_runlist_event_pending_f"),
            "fifo_channel": source_constant(fifo, "fifo_intr_0_channel_intr_pending_f")}

class Native:
    def __init__(self, label):
        self.label = label
        self.events = []
        self.qmp = []
        self.qs = pathlib.Path("qtest.sock").resolve()
        self.ms = pathlib.Path("qmp.sock").resolve()
        self.argv = [str(pathlib.Path("qemu").resolve()), "-machine", "tegrax1", "-m", "1024",
                     "-audio", "driver=none", "-nodefaults", "-display", "none", "-monitor", "none",
                     "-serial", "none", "-S", "-qtest", "unix:"+str(self.qs)+",server=on,wait=off",
                     "-qmp", "unix:"+str(self.ms)+",server=on,wait=off"]
    def __enter__(self):
        for p in (self.qs, self.ms): p.unlink(missing_ok=True)
        self.err = (OUT / (self.label+".stderr")).open("wb")
        self.p = subprocess.Popen(self.argv, stdout=self.err, stderr=self.err)
        try:
            for _ in range(250):
                if self.qs.exists() and self.ms.exists(): break
                require(self.p.poll() is None, "QEMU exited during startup")
                time.sleep(.02)
            self.q = socket.socket(socket.AF_UNIX)
            self.m = socket.socket(socket.AF_UNIX)
            self.q.settimeout(8); self.m.settimeout(8)
            self.q.connect(str(self.qs)); self.m.connect(str(self.ms))
            self.qf = self.q.makefile("rwb"); self.mf = self.m.makefile("rwb")
            require("QMP" in self.recv(), "missing QMP greeting")
            self.cmd("qmp_capabilities")
            require(self.cmd("query-status")["running"] is False, "CPU running")
            queue = ["/machine"]; seen = set(); gpu = []
            while queue and len(seen) < 1500:
                path = queue.pop(0)
                if path in seen: continue
                seen.add(path)
                for prop in self.cmd("qom-list", {"path": path}):
                    typ = prop["type"]
                    if typ.startswith("child<") and typ.endswith(">"):
                        child = path.rstrip("/")+"/"+prop["name"]
                        if typ == "child<tegra.gpu>": gpu.append(child)
                        queue.append(child)
                if gpu: break
            require(len(gpu) == 1, gpu)
            self.gpu = gpu[0]
            self.send("irq_intercept_out "+self.gpu+" sysbus-irq")
            require(self.rd(BASE) == 0x12b000a1, "wrong GPU")
            return self
        except BaseException:
            self.close()
            raise
    def recv(self):
        raw = self.mf.readline()
        require(bool(raw), "QMP EOF")
        z = json.loads(raw)
        self.qmp.append({"recv": z})
        return z
    def cmd(self, op, args=None):
        ident = "q"+str(len(self.qmp))
        v = {"execute": op, "id": ident}
        if args is not None: v["arguments"] = args
        self.qmp.append({"send": v})
        self.mf.write((json.dumps(v)+"\n").encode()); self.mf.flush()
        while True:
            z = self.recv()
            if z.get("id") == ident:
                require("return" in z, z)
                return z["return"]
            require("event" in z, z)
    def send(self, command):
        self.qf.write((command+"\n").encode()); self.qf.flush()
        irqs = []
        for _ in range(128):
            raw = self.qf.readline()
            require(bool(raw), "QTest EOF")
            s = raw.decode().strip()
            m = re.fullmatch(r"IRQ (raise|lower) (\d+)", s)
            if m:
                irqs.append([m[1], int(m[2])]); continue
            self.events.append({"command": command, "response": s, "irq": irqs})
            require(s.startswith("OK"), s)
            return s
        raise RuntimeError("asynchronous event limit")
    def rd(self, addr):
        return int(self.send("readl %#x"%addr).split()[1], 16)
    def wr(self, addr, value):
        require(self.send("writel %#x %#x"%(addr, value)) == "OK", "write response")
    def set(self, name, val):
        self.wr(BASE+REG[name], val)
    def snapshot(self):
        return {k: self.rd(BASE+v) for k,v in REG.items()}
    def window(self, action):
        start = len(self.events); action()
        vals = self.snapshot()
        irq = [x for e in self.events[start:] for x in e["irq"]]
        return {"values": vals, "irq": irq}
    def __exit__(self, typ, val, tb):
        try:
            if typ is None:
                require(self.cmd("query-status")["running"] is False, "CPU running")
                self.cmd("quit")
                require(self.p.wait(timeout=5) == 0, "unclean exit")
        finally: self.close()
    def close(self):
        for k in ("qf","mf","q","m"):
            if hasattr(self,k): getattr(self,k).close()
        if self.p.poll() is None: self.p.terminate()
        try: self.p.wait(timeout=4)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()
        self.err.close()
        for p in (self.qs,self.ms): p.unlink(missing_ok=True)
        write_json(self.label+"-transport.json", {"argv": self.argv, "events":self.events,
                   "qmp":self.qmp,"gpu_path":getattr(self,"gpu",None),"exit":self.p.returncode})

def configure(n, b, stall, nonstall, mask, fifo):
    for k,v in {"en_stall":stall,"en_nonstall":nonstall,"mask_stall":b["mc_fifo"] if mask else 0,
                "mask_nonstall":b["mc_fifo"] if mask else 0,
                "fifo_en0":b["fifo_runlist"] if fifo else 0,
                "fifo_en1":b["fifo_channel"] if fifo else 0}.items():
        n.set(k,v)

def gates(bits):
    rows = {}
    for label, config in {"disabled":(0,0,0,0),"stall_only":(1,0,1,1),
                          "nonstall_only":(0,1,1,1),"both":(1,1,1,1),
                          "no_mc_mask":(1,1,0,1),"no_fifo_enable":(1,1,1,0)}.items():
        with Native("r68-"+label) as n:
            w = {"configured":n.window(lambda:configure(n,bits,*config))}
            require(w["configured"]["values"]["runlist"]==0,"reset runlist")
            w["trigger"]=n.window(lambda:n.set("legacy",3))
            w["mask_while_pending"]=n.window(lambda:n.set("en_nonstall",0))
            w["resume_while_pending"]=n.window(lambda:n.set("en_nonstall",1))
            w["partial_clear"]=n.window(lambda:n.set("runlist",1))
            w["final_clear"]=n.window(lambda:n.set("runlist",2))
            w["absent_fifo_ack"]=n.window(lambda:n.set("fifo",bits["fifo_runlist"]))
            require([w[k]["values"]["runlist"] for k in ("trigger","partial_clear","final_clear")]==[3,2,0],w)
            rows[label]=w
            print("R68",label,json.dumps(w,sort_keys=True),flush=True)
    require(rows["disabled"]["trigger"]["irq"]==[["raise",1]],"historical positive control")
    require(rows["disabled"]["final_clear"]["irq"]==[["lower",1]],"historical clear control")
    write_json("r68-receipt.json",{"schema":"cre.gpu.r68.original-driver-gates/1","profile":os.environ["PROFILE"],"registers":REG,"bits":bits,
      "rows":rows,"scope":"legacy synthetic stimulus with driver-derived gate settings; not actual driver event generation",
      "physical_equivalence":False,"driver_executed":False})

def producer():
    source=(REFS/"fifo_gk20a.c").read_text()
    defaults=(REFS/"fifo_gk20a.h").read_text()
    names=["gk20a_get_ch_runlist_entry","gk20a_get_tsg_runlist_entry","gk20a_fifo_runlist_hw_submit"]
    snippets=[function(source,n) for n in names]
    defs=[]
    for n in ("NVGPU_FIFO_DEFAULT_TIMESLICE_TIMEOUT","NVGPU_FIFO_DEFAULT_TIMESLICE_SCALE"):
        m=re.search(r"^#define\s+"+n+r"\s+\d+UL\s*$",defaults,re.M)
        require(m is not None,n); defs.append(m[0])
    c=r'''
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
typedef uint32_t u32;
typedef uint64_t u64;
#include "hw_fifo_gm20b.h"
#include "hw_ram_gm20b.h"
struct channel_gk20a {u32 chid;};
struct tsg_gk20a {u32 tsgid,num_active_channels,timeslice_timeout,timeslice_scale;};
struct mem_stub {u64 addr;};
struct fifo_runlist_info_gk20a {struct mem_stub mem[1];};
struct gk20a {struct {struct fifo_runlist_info_gk20a runlist_info[1];} fifo;};
static u64 nvgpu_mem_get_addr(struct gk20a *g,struct mem_stub *m){(void)g;return m->addr;}
static u32 u64_lo32(u64 n){return (u32)n;}
/* Fixture chooses coherent-system aperture; not an original DMA implementation. */
static u32 nvgpu_aperture_mask(struct gk20a *g,struct mem_stub *m,u32 n,u32 c,u32 v){
    (void)g;(void)m;(void)n;(void)v;return c;
}
static void gk20a_writel(struct gk20a *g,u32 a,u32 v){(void)g;printf("WRITE %08x %08x\n",a,v);}
'''
    c+="\n"+"\n".join(defs+snippets)+r'''
int main(void){
    struct gk20a g={0};
    g.fifo.runlist_info[0].mem[0].addr=0x80010000ULL;
    struct channel_gk20a a={7}, b={11};
    struct tsg_gk20a t={5,2,0,0};
    u32 e[2];
    gk20a_get_ch_runlist_entry(&a,e);printf("ENTRY ch7 %08x %08x\n",e[0],e[1]);
    gk20a_get_ch_runlist_entry(&b,e);printf("ENTRY ch11 %08x %08x\n",e[0],e[1]);
    gk20a_get_tsg_runlist_entry(&t,e);printf("ENTRY tsg %08x %08x\n",e[0],e[1]);
    puts("SUBMIT 0");gk20a_fifo_runlist_hw_submit(&g,0,0,0);
    puts("SUBMIT 1");gk20a_fifo_runlist_hw_submit(&g,0,1,0);
    puts("SUBMIT 3");gk20a_fifo_runlist_hw_submit(&g,0,3,0);
    return 0;
}
'''
    pathlib.Path("producer.c").write_text(c)
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-Irefs","producer.c","-o","producer"],check=True)
    raw=subprocess.check_output(["./producer"],text=True)
    (OUT/"producer-output.txt").write_text(raw)
    entries={}; writes={}; count=None
    for line in raw.splitlines():
        p=line.split()
        if p[0]=="ENTRY": entries[p[1]]=[int(v,16) for v in p[2:]]
        elif p[0]=="SUBMIT": count=int(p[1]); writes[count]=[]
        elif p[0]=="WRITE": writes[count].append([int(v,16) for v in p[1:]])
        else: raise RuntimeError(line)
    require(entries["ch7"]==[7,0] and entries["ch11"]==[11,0],entries)
    a,z=entries["tsg"]
    require(z==0 and a&0xfff==5 and (a>>13)&1==1 and (a>>14)&15==3 and (a>>18)&255==128 and a>>26==2,entries)
    for count in (0,1,3):
        expect=([[REG["base"],0x20000000|(RAM>>12)]] if count else [])+[[REG["submit"],count]]
        require(writes[count]==expect,(count,writes))
    return entries,writes,{n:hashlib.sha256(s.encode()).hexdigest() for n,s in zip(names,snippets)}

def descriptor_shape(words, count):
    if len(words)!=count*2: return False
    remaining=0
    for i in range(0,len(words),2):
        a,b=words[i:i+2]
        if b!=0 or a&0x1000: return False
        if a&0x2000:
            if remaining or (a>>26)==0: return False
            remaining=a>>26
        else:
            if a&~0xfff: return False
            if remaining: remaining-=1
    return remaining==0

def runlists(bits):
    entries,writes,fn_hash=producer()
    rows={}
    tsg=entries["tsg"]+entries["ch7"]+entries["ch11"]
    cases={"empty":(0,[]),"channel_shaped":(1,entries["ch7"]),
           "tsg_shaped":(3,tsg),"reserved_word":(1,[7,1]),
           "truncated_group":(3,entries["tsg"]+entries["ch7"]+[0x1000,0])}
    for label,(count,words) in cases.items():
        valid=descriptor_shape(words,count)
        require(valid==(label in ("empty","channel_shaped","tsg_shaped")),(label,words))
        with Native("r69-"+label) as n:
            configure(n,bits,1,1,1,1)
            for i,val in enumerate(words):n.wr(RAM+4*i,val)
            before=[n.rd(RAM+4*i) for i in range(len(words))]
            require(before==words,"guest RAM staging")
            def submit():
                for addr,val in writes[count]: n.wr(BASE+addr,val)
            observed=n.window(submit)
            after=[n.rd(RAM+4*i) for i in range(len(words))]
            require(after==before,"unexpected memory mutation")
            require(observed["values"]["submit"]==count,"submit readback")
            rows[label]={"count":count,"descriptor_shape_valid":valid,"guest_words_before":before,
                         "guest_words_after":after,"driver_extracted_writes":writes[count],
                         "observed":observed,"gpu_dma_read_observed":None}
            print("R69",label,json.dumps(rows[label],sort_keys=True),flush=True)
    write_json("r69-receipt.json",{"schema":"cre.gpu.r69.driver-produced-runlist-shape/1","profile":os.environ["PROFILE"],
        "function_sha256":fn_hash,"entries":entries,"writes":writes,"rows":rows,
        "scope":"original extracted producer compiled against exact source headers and explicit stubs; native paused guest RAM and MMIO transport only",
        "aperture_stub":"coherent system memory","full_channel_context_validated":False,"dma_read_observed":None,
        "driver_executed_in_guest":False,"physical_equivalence":False})
if __name__=="__main__":
    OUT.mkdir(exist_ok=True)
    b=source_contract()
    if os.environ["LANE"]=="gates":gates(b)
    elif os.environ["LANE"]=="runlist":runlists(b)
    else: raise RuntimeError("unknown lane")
