#!/usr/bin/env python3
"""Original channel producer and native CCSR transport census, no GPU execution."""
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
sys.dont_write_bytecode=True
src=pathlib.Path(__file__).resolve().parents[1]/"cre_gpu_r68_r69"/"probe.py"
spec=importlib.util.spec_from_file_location("r68",src)
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
REF=pathlib.Path("refs")
BASE=0x57000000
INSTANCE=0x80020000
IDS=(0,7,127,128,511)
def require(x,why):
    if not x:raise RuntimeError(str(why))
def extract(text,name):
    m=re.search(r"\b(?:void|u32)\s+"+name+r"\([^)]*\)\s*\{",text)
    require(m is not None,name)
    depth=1
    for i in range(m.end(),len(text)):
        if text[i]=="{":depth+=1
        if text[i]=="}":
            depth-=1
            if depth==0:return text[m.start():i+1]
    raise RuntimeError(name)
def compile_producer():
    gm=(REF/"fifo_gm20b.c").read_text()
    gk=(REF/"fifo_gk20a.c").read_text()
    hal=(REF/"hal_gm20b.c").read_text()
    donor=(REF/"gpu.c").read_text()
    for n in ("channel_gm20b_bind","gk20a_fifo_channel_unbind","gk20a_fifo_enable_channel","gk20a_fifo_disable_channel","gm20b_fifo_get_num_fifos"):
        require(n in hal,n)
    require("size_t num_channels = 0x80;" in donor,"donor USERD bound")
    require("uint32_t inst[134]={};" in donor,"donor context read length")
    require("inst_ptr &= (1ULL<<34)-1;" in donor,"donor instance address mask")
    names=[("channel_gm20b_bind",gm),("gm20b_fifo_get_num_fifos",gm),
           ("gk20a_fifo_enable_channel",gk),("gk20a_fifo_disable_channel",gk),("gk20a_fifo_channel_unbind",gk)]
    snippets={n:extract(t,n) for n,t in names}
    c=r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#include "hw_ccsr_gm20b.h"
#include "hw_ram_gm20b.h"
struct gk20a {u32 status;};
struct nvgpu_mem {u64 addr;};
struct channel_gk20a {struct gk20a *g; struct nvgpu_mem inst_block; u32 chid; bool bound;};
#define nvgpu_log_info(...) ((void)0)
#define nvgpu_log_fn(...) ((void)0)
#define nvgpu_smp_wmb() ((void)0)
static u64 nvgpu_inst_block_addr(struct gk20a *g,struct nvgpu_mem *m){(void)g;return m->addr;}
static u32 nvgpu_aperture_mask(struct gk20a *g,struct nvgpu_mem *m,u32 n,u32 c,u32 v){(void)g;(void)m;(void)n;(void)v;return c;}
static u32 gk20a_readl(struct gk20a *g,u32 a){printf("READ %08x %08x\n",a,g->status);return g->status;}
static void gk20a_writel(struct gk20a *g,u32 a,u32 v){(void)g;printf("WRITE %08x %08x\n",a,v);}
static void nvgpu_atomic_set(bool *b,bool value){*b=value;}
static bool nvgpu_atomic_cmpxchg(bool *b,bool expected,bool desired){bool prior=*b;if(prior==expected)*b=desired;return prior;}
'''
    c+="\n"+"\n".join(snippets.values())+r'''
int main(int argc,char **argv){
    if(argc!=5)return 2;
    struct gk20a g={.status=(u32)strtoul(argv[3],NULL,0)};
    struct channel_gk20a ch={.g=&g,.inst_block={.addr=0x80020000ULL},.chid=(u32)strtoul(argv[2],NULL,0),.bound=atoi(argv[4])!=0};
    printf("CONTRACT %u %u %u %u\n",gm20b_fifo_get_num_fifos(&g),ram_in_base_shift_v(),ram_fc_gp_base_w(),ram_in_page_dir_base_lo_w());
    if(!strcmp(argv[1],"bind"))channel_gm20b_bind(&ch);
    else if(!strcmp(argv[1],"enable"))gk20a_fifo_enable_channel(&ch);
    else if(!strcmp(argv[1],"disable"))gk20a_fifo_disable_channel(&ch);
    else if(!strcmp(argv[1],"unbind"))gk20a_fifo_channel_unbind(&ch);
    else return 2;
    printf("BOUND %u\n",(unsigned)ch.bound);
    return 0;
}
'''
    pathlib.Path("producer.c").write_text(c)
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-Irefs","producer.c","-o","producer"],check=True)
    return {n:hashlib.sha256(s.encode()).hexdigest() for n,s in snippets.items()}
def produce(op,ch,status,bound):
    raw=subprocess.check_output(["./producer",op,str(ch),hex(status),str(int(bound))],text=True)
    lines=raw.splitlines()
    require(lines[0]=="CONTRACT 512 12 18 128",lines)
    writes=[];reads=[]
    for l in lines[1:-1]:
        k,a,v=l.split();pair=[int(a,16),int(v,16)]
        if k=="WRITE":writes.append(pair)
        elif k=="READ":reads.append(pair)
        else:raise RuntimeError(l)
    require(lines[-1] in ("BOUND 0","BOUND 1"),lines)
    return {"writes":writes,"reads":reads,"bound_stub":lines[-1]=="BOUND 1","raw":raw}
def run():
    h=compile_producer()
    rows={}
    for ch in IDS:
        with r.Native("r73-ch"+str(ch)) as n:
            inst=0x800000+ch*8;ctl=inst+4
            neighbor=1 if ch==0 else ch-1
            na=BASE+0x800000+neighbor*8
            baseline=[n.rd(na),n.rd(na+4)]
            require(n.rd(BASE+inst)==n.rd(BASE+ctl)==0,"reset registers")
            seq={};bound=False
            for op in ("bind","disable","enable","unbind","unbind"):
                status=n.rd(BASE+ctl)
                prod=produce(op,ch,status,bound)
                if op=="bind":expect=[[inst,0xa0080020],[ctl,(status&~0x400)|0x400]]
                elif op=="disable":expect=[[ctl,status|0x800]]
                elif op=="enable":expect=[[ctl,status|0x400]]
                else:expect=[[inst,0]] if bound else []
                require(prod["writes"]==expect,(op,ch,prod,expect))
                require(prod["reads"]==([[ctl,status]] if op!="unbind" else []),prod)
                before=len(n.events)
                for a,v in prod["writes"]:n.wr(BASE+a,v)
                raw=[n.rd(BASE+inst),n.rd(BASE+ctl)]
                after=[n.rd(na),n.rd(na+4)]
                require(after==baseline,"neighbor changed")
                edges=[irq for e in n.events[before:] for irq in e["irq"]]
                require(not edges,"unexpected interrupt")
                bound=prod["bound_stub"]
                key=op if op not in seq else op+"_again"
                seq[key]={"producer":prod,"actual_instance":raw[0],"actual_control":raw[1],
                          "actual_enabled_bit":bool(raw[1]&1),"neighbor":after,"irq":edges}
            rows[str(ch)]=seq
            print("R73",ch,json.dumps({k:{a:v for a,v in x.items() if a!="producer"} for k,x in seq.items()},sort_keys=True),flush=True)
    receipt={"schema":"cre.gpu.r73.channel-producer-transport/1",
       "binary_sha256":hashlib.sha256(pathlib.Path("qemu").read_bytes()).hexdigest(),
       "source_function_sha256":h,"rows":rows,
       "original_ccsr_entries":512,"donor_userd_iteration_bound":128,
       "donor_context_read_words":134,"donor_instance_address_mask_bits":34,
       "actual_driver_executed":False,"context_dma_executed":False,"scheduler_qualified":False,
       "physical_equivalence":False,"scope":"source-extracted producer functions with synthetic stubs; actual paused native CCSR readback only"}
    r.write_json("r73-receipt.json",receipt)
    print("R73_PASS",json.dumps({"channels":list(rows),"operations":sum(len(x) for x in rows.values()),"binary_sha256":receipt["binary_sha256"]},sort_keys=True))
if __name__=="__main__":
    r.OUT.mkdir(exist_ok=True)
    run()
