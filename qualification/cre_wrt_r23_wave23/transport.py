#!/usr/bin/env python3
"""Actual upstream caller + PCIe source functions, with isolated fixture seams.
No native kernel, PCIe device, DMA/IRQ or physical effects. The adapter rejects
unwitnessed completion even when the unmodified upstream function returns zero.
Only own ARM ELF/BIN and derived receipts persist.
"""
import ctypes
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from urllib.request import Request,urlopen

PIN="db97edf20fadea2617805006f5230665fadc6a8c"
W22="b21073ae9758e7775420340b7008f30b61ee6e81"
DIR=Path("historical-wave22/qualification/cre_wrt_r23_wave22")
sys.path.insert(0,str(DIR.resolve()))
from arm_build import build, verified_file, require,sha
from driver_slice import execute
import hashlib

OUT=Path("out-transport")
PINS={"hif/fwcmd.c":"aa8df6ac7652e53fceda3845dec6db569b3fbfb3",
      "hif/hostcmd.h":"8d54bc32fd10ed76007470eae8487f9128f1e732",
      "hif/pcie/pcie.c":"81dbfe53857cd78d11abeac194834568ebb2a214",
      "hif/pcie/dev.h":"f7173e077e6535c2b2c503cc8ad2df462ca3d321"}

def get(name):
    with urlopen(Request(f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/{name}",
               headers={"User-Agent":"rdte-wrt-transport-slice/1"}),timeout=30) as f:
        raw=f.read(2_000_001)
    require(0<len(raw)<=2_000_000,"source bounds")
    require(hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()==PINS[name],"source identity")
    return raw

def extract(src,pattern):
    m=re.search(pattern,src,re.M|re.S)
    require(m is not None,"source extraction")
    return m.group(0)

def compile_adapter(temp):
    raw={n:get(n) for n in PINS}
    pcie=raw["hif/pcie/pcie.c"].decode()
    hdr=raw["hif/hostcmd.h"].decode()
    dev=raw["hif/pcie/dev.h"].decode()
    caller=extract(raw["hif/fwcmd.c"].decode(),r"^int mwl_fwcmd_reg_bb\(.*?^\}")
    parts=[extract(pcie,r"^static "+typ+r" "+name+r"\(.*?^\}")
           for typ,name in (("bool","pcie_chk_adapter"),("void","pcie_send_cmd"),("int","pcie_wait_complete"),("int","pcie_exec_cmd"))]
    structs=[extract(hdr,r"^struct "+n+r"\s*\{.*?^\}\s*__packed\s*;") for n in ("hostcmd_header","hostcmd_cmd_bbp_reg_access")]
    defines=[extract(src,r"^#define[ \t]+"+name+r"[ \t]+[^\n]+") for src,name in
        [(hdr,"HOSTCMD_CMD_BBP_REG_ACCESS"),(pcie,"MAX_WAIT_FW_COMPLETE_ITERATIONS")]+
        [(dev,n) for n in ("MACREG_REG_GEN_PTR","MACREG_REG_INT_CODE","MACREG_REG_H2A_INTERRUPT_EVENTS","MACREG_H2ARIC_BIT_DOOR_BELL")]]
    prefix=r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error fixture requires little endian
#endif
#define cpu_to_le16(x) ((uint16_t)(x))
#define le16_to_cpu(x) ((uint16_t)(x))
#define BIT(x) (1u<<(x))
#define MWL8997 3
#define MWL8964 2
#define MWL_VENDOR_EVENT_CMD_TIMEOUT 1
#define might_sleep() ((void)0)
#define wiphy_err(...) ((void)0)
#define wiphy_warn(...) ((void)0)
#define wiphy_debug(...) ((void)0)
struct mutex { int held; int faults; };
static void mutex_lock(struct mutex *m) { if (m->held) ++m->faults; m->held=1; }
static void mutex_unlock(struct mutex *m) { if (!m->held) ++m->faults; m->held=0; }
struct ieee80211_hw { void *priv; void *wiphy; };
struct mwl_priv {
    struct ieee80211_hw *hw;
    union { uint16_t align[8]; unsigned char bytes[16]; } packet;
    unsigned char *pcmd_buf;
    struct mutex fwcmd_mutex;
    struct { void *priv; } hif;
    u32 pphys_cmd_buf;
    int chip_type;
    bool cmd_timeout, in_send_cmd, rmmod, dump_hostcmd, heartbeat;
};
struct pcie_priv { struct mwl_priv *mwl_priv; unsigned char *iobase1; };
typedef int (*dispatch_fn)(unsigned char *, size_t);
struct receipt { int raw_rc, guard_rc, pointer_writes, doorbells, polls, dispatches,
    completed, timeout_events, mutex_ok, faults, timeout_flag; };
static struct receipt obs;
static unsigned char regs[4096];
static struct mwl_priv *current;
static int scenario;
static dispatch_fn dispatch;
static int mwl_hif_exec_cmd(struct ieee80211_hw *, unsigned short);
"""
    middle=r"""
static u32 readl(unsigned char *p) {
    if (p!=regs+MACREG_REG_INT_CODE) { ++obs.faults; return 0xffffffffu; }
    return scenario==2?0xffffffffu:0;
}
static void writel(u32 v,unsigned char *p) {
    if (p==regs+MACREG_REG_GEN_PTR && v==current->pphys_cmd_buf && !obs.doorbells)
        ++obs.pointer_writes;
    else if (p==regs+MACREG_REG_H2A_INTERRUPT_EVENTS &&
             v==MACREG_H2ARIC_BIT_DOOR_BELL && obs.pointer_writes==1)
        ++obs.doorbells;
    else ++obs.faults;
}
static void vendor_cmd_basic_event(void *w,int event) {
    (void)w;
    if (event==MWL_VENDOR_EVENT_CMD_TIMEOUT) ++obs.timeout_events;
    else ++obs.faults;
}
static void usleep_range(int lo,int hi) {
    if (lo==1000 && hi==2000) {
        ++obs.polls;
        if (scenario==5 && obs.polls==1) current->rmmod=true;
        if (scenario==0 && obs.polls==1 && obs.pointer_writes==1 && obs.doorbells==1) {
            ++obs.dispatches;
            if (dispatch(current->pcmd_buf,16)==0) obs.completed=1;
        }
    } else if (lo!=3000 || hi!=5000) ++obs.faults;
}
"""
    footer=r"""
_Static_assert(sizeof(struct hostcmd_header)==8,"header");
_Static_assert(sizeof(struct hostcmd_cmd_bbp_reg_access)==16,"packet");
static int mwl_hif_exec_cmd(struct ieee80211_hw *hw,unsigned short cmd) {
    struct mwl_priv *p=hw->priv;
    if (!p->fwcmd_mutex.held) { ++obs.faults; return -EIO; }
    obs.raw_rc=pcie_exec_cmd(hw,cmd);
    /* Independent fixture admission: no completion from raw return alone. */
    obs.guard_rc=obs.raw_rc;
    if (!obs.raw_rc && (!obs.completed || obs.dispatches!=1 || obs.doorbells!=1 ||
        obs.pointer_writes!=1 || obs.faults ||
        le16_to_cpu(*((__le16 *)&p->pcmd_buf[0]))!=(0x8000|cmd)))
        obs.guard_rc=-EIO;
    return obs.guard_rc;
}
int fixture(unsigned flag,unsigned index,uint32_t *value,int mode,
            dispatch_fn cb,struct receipt *out) {
    struct mwl_priv p={0};
    struct ieee80211_hw hw={.priv=&p};
    struct pcie_priv h={.mwl_priv=&p,.iobase1=regs};
    memset(&obs,0,sizeof(obs));
    p.hw=&hw;p.hif.priv=&h;p.pcmd_buf=p.packet.bytes;
    p.pphys_cmd_buf=0x1000;p.chip_type=MWL8964;p.heartbeat=true;
    p.in_send_cmd=(mode==3);p.rmmod=(mode==4);
    scenario=mode;current=&p;dispatch=cb;
    int rc=mwl_fwcmd_reg_bb(&hw,(u8)flag,index,value);
    obs.mutex_ok=(!p.fwcmd_mutex.held && !p.fwcmd_mutex.faults);
    obs.timeout_flag=p.cmd_timeout;
    *out=obs;current=0;dispatch=0;return rc;
}
"""
    source=prefix+"\n"+"\n".join(defines+structs)+"\n"+middle+"\n"+"\n".join(parts)+"\n"+caller+"\n"+footer
    p=Path(temp)/"driver-transport.c";p.write_text(source)
    so=Path(temp)/"driver-transport.so"
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",
        "-fsanitize=undefined","-fno-sanitize-recover=all",str(p),"-o",str(so)],check=True,timeout=45)
    fields="raw_rc guard_rc pointer_writes doorbells polls dispatches completed timeout_events mutex_ok faults timeout_flag".split()
    class Receipt(ctypes.Structure):
        _fields_=[(name,ctypes.c_int) for name in fields]
    cbtype=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.POINTER(ctypes.c_uint8),ctypes.c_size_t)
    lib=ctypes.CDLL(str(so))
    lib.fixture.argtypes=[ctypes.c_uint,ctypes.c_uint,ctypes.POINTER(ctypes.c_uint32),ctypes.c_int,cbtype,ctypes.POINTER(Receipt)]
    lib.fixture.restype=ctypes.c_int
    return lib,cbtype,Receipt,fields,{"source_sha256":{n:sha(b) for n,b in raw.items()},
      "extracted_function_sha256":[sha(x.encode()) for x in parts+[caller]],
      "fixture_sha256":sha(source.encode()),"fixture_so_sha256":sha(so.read_bytes())}

def main():
    report={"schema":"rdte.w8964.compiled-pcie-lifecycle/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ACTUAL_COMPILED_UPSTREAM_TRANSPORT_FUNCTIONS_WITH_SYNTHETIC_BUS_ONLY",
      "native_kernel":False,"physical_access":False,"actual_pcie_dma_irq":False,"full_cre":False,"f3_accepted":False}
    try:
        # Verify exact historical Python donors before using their code.
        for n,b in (("arm_build.py","64a1d0be860b580953750056cc239463c8522322"),
                    ("driver_slice.py","bdcefcc9932283e212f848e8582b20340a62e20d")):
            verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/"+n,W22,b)
        src=verified_file("historical-bbp","qualification/cre_wrt_r21/f3/hostcmd-bbp.S",
             "b51acd06be037c6e376b9832508fcb717be8b69a","73b16ab25b2120fd26644ff996d536de341bf77e")
        own,entry,info=build(OUT/"build","cre_hostcmd_bbp",[src])
        require(info["bin_sha256"]=="ba9df07119a649ce43ec1b33aa82fe882278746a4cca3054d14d01802d60f20a","dispatcher identity")
        report["source_built"]=info
        with tempfile.TemporaryDirectory() as temp:
            lib,cbtype,Receipt,fields,provenance=compile_adapter(temp)
            report["driver_transport_source"]=provenance
            cases=[(f,v,x,0) for f in (0,1) for v in (0,0x9b) for x in (0,0x12345678)]
            cases += [(f,0x9b,0x12345678,m) for f in (0,1) for m in (1,2,3,4,5)]
            for flag,value,initial,mode in cases:
                errors=[];effect=[]
                @cbtype
                def run_candidate(p,n):
                    try:
                        packet=ctypes.string_at(p,n)
                        expected=struct.pack("<HHBBHHHBBBB",0x1a,16,0,0,0,flag,0x83,value,0,0,0)
                        require(n==16 and packet==expected,"caller bytes")
                        rc,resp,final,events,steps=execute(own,entry,packet,initial)
                        answer=bytearray(packet);struct.pack_into("<H",answer,0,0x801a)
                        if flag==0:answer[12]=initial&255
                        require(rc==0 and resp==answer and final==(initial if flag==0 else value),"candidate response")
                        require(events==([("read",None)] if flag==0 else [("write",value)]),"effect witness")
                        ctypes.memmove(p,resp,n)
                        effect.append({"response_sha256":sha(resp),"register_event_count":len(events),"steps":steps})
                        return 0
                    except Exception as e:errors.append(str(e));return -1
                val=ctypes.c_uint32(value);obs=Receipt()
                rc=lib.fixture(flag,0x83,ctypes.byref(val),mode,run_candidate,ctypes.byref(obs))
                d={k:getattr(obs,k) for k in fields}
                require(not errors and d["mutex_ok"]==1 and d["faults"]==0,"fixture error: "+str(errors))
                if mode==0:
                    require(rc==d["raw_rc"]==d["guard_rc"]==0 and val.value==(initial&255 if flag==0 else value),"completed caller")
                    require(d["pointer_writes"]==d["doorbells"]==d["dispatches"]==d["completed"]==1 and d["polls"]==2 and len(effect)==1,"completion evidence")
                else:
                    require(rc==d["guard_rc"]==-5 and val.value==value and d["dispatches"]==d["completed"]==0 and not effect,"denial")
                    if mode==1:
                        require(d["raw_rc"]==-5 and d["polls"]==10000 and d["timeout_flag"]==d["timeout_events"]==1,"timeout")
                    else:require(d["polls"]==(1 if mode==5 else 0) and d["doorbells"]==(1 if mode==5 else 0),"lifecycle boundary")
                report["cases"].append({"action":flag,"scenario":mode,"observed":d,"caller_rc":rc,
                    "effect":effect[0] if effect else None})
        require(len(report["cases"])==18,"case count")
        report["verdict"]="PASS_COMPILED_DRIVER_TRANSPORT_GUARDED_COMPLETION"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
