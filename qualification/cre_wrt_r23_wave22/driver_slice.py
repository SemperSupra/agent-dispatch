#!/usr/bin/env python3
"""Actual upstream driver source slice -> source-built ARM dispatcher -> caller.
Test-only userspace adapter and disposable emulated register, not kernel or PCIe.
Upstream source acquired ephemerally; only derived receipts and own ELF persist.
"""
import ctypes
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from urllib.request import Request,urlopen
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID,
    UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,__version__)
from unicorn import arm_const as ac
from arm_build import build, verified_file, require,sha, BASE

PIN="db97edf20fadea2617805006f5230665fadc6a8c"
SOURCE_PINS={"hif/fwcmd.c":"aa8df6ac7652e53fceda3845dec6db569b3fbfb3",
             "hif/hostcmd.h":"8d54bc32fd10ed76007470eae8487f9128f1e732"}
OUT=Path("out-driver-slice")
PACKET=0x20000000
STACK=0x30000000
STOP=0x40000000
PAGE=4096
MMIO=0xa000420c
MMIOPAGE=MMIO&~4095

def upstream(path):
    with urlopen(Request(f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/{path}",
          headers={"User-Agent":"rdte-wrt-source-slice/1"}),timeout=30) as f:
        raw=f.read(2_000_001)
    require(0<len(raw)<=2_000_000,"source bounds")
    require(hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()==SOURCE_PINS[path],"source blob")
    return raw

def compile_slice(temp):
    raw={name:upstream(name) for name in SOURCE_PINS}
    src=raw["hif/fwcmd.c"].decode();hdr=raw["hif/hostcmd.h"].decode()
    m=re.search(r"(?ms)^int mwl_fwcmd_reg_bb\(.*?^\}",src)
    require(m is not None,"exact caller extraction")
    function=m.group(0)
    structures=[]
    for name in ("hostcmd_header","hostcmd_cmd_bbp_reg_access"):
        match=re.search(r"(?ms)^struct "+name+r"\s*\{.*?^\}\s*__packed\s*;",hdr)
        require(match is not None,"source structure extraction")
        structures.append(match.group(0))
    define=re.search(r"(?m)^#define\s+HOSTCMD_CMD_BBP_REG_ACCESS\s+0x001a\b",hdr)
    require(define is not None,"source command identity")
    # The source function and both packed structures are included verbatim.
    # This adapter intentionally models only its local mutex and transport seam.
    shim=r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error fixture requires little endian host
#endif
#define cpu_to_le16(x) ((uint16_t)(x))
struct mutex { int held; int faults; };
static void mutex_lock(struct mutex *m) {
    if (m->held) ++m->faults;
    m->held=1;
}
static void mutex_unlock(struct mutex *m) {
    if (!m->held) ++m->faults;
    m->held=0;
}
struct mwl_priv { unsigned char pcmd_buf[16]; struct mutex fwcmd_mutex; };
struct ieee80211_hw { void *priv; };
typedef int (*transport_fn)(unsigned char *, size_t, unsigned);
static transport_fn transport;
static int mwl_hif_exec_cmd(struct ieee80211_hw *hw, unsigned cmd) {
    struct mwl_priv *p=hw->priv;
    if (!p->fwcmd_mutex.held) { ++p->fwcmd_mutex.faults; return -1; }
    return transport(p->pcmd_buf,sizeof(p->pcmd_buf),cmd);
}
"""
    footer=r"""
_Static_assert(sizeof(struct hostcmd_header)==8,"header");
_Static_assert(sizeof(struct hostcmd_cmd_bbp_reg_access)==16,"packet");
_Static_assert(offsetof(struct hostcmd_cmd_bbp_reg_access,action)==8,"action");
_Static_assert(offsetof(struct hostcmd_cmd_bbp_reg_access,offset)==10,"offset");
_Static_assert(offsetof(struct hostcmd_cmd_bbp_reg_access,value)==12,"value");
int fixture_call(unsigned flag, uint32_t reg, uint32_t *val,
                 transport_fn fn, int *mutex_ok) {
    struct mwl_priv p;
    memset(&p,0,sizeof(p));
    memset(p.pcmd_buf,0xa5,sizeof(p.pcmd_buf));
    struct ieee80211_hw hw={.priv=&p};
    transport=fn;
    int rc=mwl_fwcmd_reg_bb(&hw,(u8)flag,reg,val);
    *mutex_ok=(!p.fwcmd_mutex.held && !p.fwcmd_mutex.faults);
    transport=0;
    return rc;
}
"""
    text=shim+"\n"+define.group(0)+"\n"+"\n".join(structures)+"\n"+function+"\n"+footer
    p=Path(temp)/"driver-slice.c";p.write_text(text)
    so=Path(temp)/"driver-slice.so"
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",
        "-fsanitize=undefined","-fno-sanitize-recover=all",str(p),"-o",str(so)],check=True,timeout=30)
    cbtype=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.POINTER(ctypes.c_uint8),ctypes.c_size_t,ctypes.c_uint)
    lib=ctypes.CDLL(str(so))
    lib.fixture_call.argtypes=[ctypes.c_uint,ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint32),cbtype,ctypes.POINTER(ctypes.c_int)]
    lib.fixture_call.restype=ctypes.c_int
    return lib,cbtype,{"upstream_source_sha256":{k:sha(v) for k,v in raw.items()},
      "verbatim_function_sha256":sha(function.encode()),"fixture_source_sha256":sha(text.encode()),
      "fixture_shared_object_sha256":sha(so.read_bytes()),"actual_kernel_module":False}

def execute(own,entry,packet,initial):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.mem_map(BASE,(len(own)+PAGE-1)&~(PAGE-1));u.mem_write(BASE,own)
    u.mem_protect(BASE,(len(own)+PAGE-1)&~(PAGE-1),UC_PROT_READ|UC_PROT_EXEC)
    for a in (PACKET,STACK,MMIOPAGE):u.mem_map(a,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    before=packet+bytes([0xa5])*(PAGE-len(packet))
    u.mem_write(PACKET,before);u.mem_write(MMIO,struct.pack("<I",initial))
    sp=STACK+0xf00
    u.reg_write(ac.UC_ARM_REG_R0,PACKET);u.reg_write(ac.UC_ARM_REG_SP,sp);u.reg_write(ac.UC_ARM_REG_LR,STOP)
    regs=[0x12340000+i for i in range(4,12)]
    for i,val in enumerate(regs,4):u.reg_write(getattr(ac,"UC_ARM_REG_R"+str(i)),val)
    fault=[];events=[];steps=0
    def deny(uc,reason):fault.append(reason);uc.emu_stop()
    def code(uc,a,n,_):
        nonlocal steps
        steps+=1
        if not (BASE<=a and a+n<=BASE+len(own) and n==4):deny(uc,"code envelope")
    def access(which,uc,a,n,val):
        if a==MMIO and n==4:events.append((which,val&0xffffffff if which=="write" else None));return
        if PACKET<=a and a+n<=PACKET+16:return
        if sp-64<=a and a+n<=sp:return
        deny(uc,"unadmitted "+which)
    def rd(uc,t,a,n,v,_):access("read",uc,a,n,v)
    def wr(uc,t,a,n,v,_):access("write",uc,a,n,v)
    def bad(uc,t,a,n,v,_):deny(uc,"unmapped");return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ,rd);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    u.emu_start(entry,STOP,timeout=500000,count=1000)
    require(not fault and u.reg_read(ac.UC_ARM_REG_PC)==STOP,"dispatcher frontier "+str(fault))
    require(u.reg_read(ac.UC_ARM_REG_SP)==sp,"stack imbalance")
    require([u.reg_read(getattr(ac,"UC_ARM_REG_R"+str(i))) for i in range(4,12)]==regs,"callee saved GPR")
    require(bytes(u.mem_read(PACKET+16,PAGE-16))==before[16:],"packet canary")
    require(bytes(u.mem_read(BASE,len(own)))==own,"code changed")
    return (u.reg_read(ac.UC_ARM_REG_R0),bytes(u.mem_read(PACKET,16)),
            struct.unpack("<I",u.mem_read(MMIO,4))[0],events,steps)

def main():
    report={"schema":"rdte.w8964.driver-source-slice-arm-dispatcher/1","verdict":"NOT_RUN",
      "claim_ceiling":"ACTUAL_COMPILED_DRIVER_FUNCTION_SYNTHETIC_TRANSPORT_OWN_ARM_ONLY",
      "native_kernel_driver":False,"native_pcie":False,"original_handler_executed":False,
      "physical_access":False,"full_cre":False,"f3_accepted":False,"cases":[]}
    try:
        require(__version__=="2.1.4","engine pin")
        src=verified_file("historical-bbp","qualification/cre_wrt_r21/f3/hostcmd-bbp.S",
             "b51acd06be037c6e376b9832508fcb717be8b69a","73b16ab25b2120fd26644ff996d536de341bf77e")
        own,entry,info=build(OUT/"build","cre_hostcmd_bbp",[src])
        own2,entry2,info2=build(OUT/"replica","cre_hostcmd_bbp",[src])
        require(own==own2 and entry==entry2 and info["elf_sha256"]==info2["elf_sha256"],"build identity")
        report.update({"source_built":info,"identical_builds":2,"upstream_commit":PIN,"unicorn":__version__})
        with tempfile.TemporaryDirectory() as temp:
            lib,cbtype,source=compile_slice(temp);report["driver_slice"]=source
            # All valid operations are confined to an isolated emulated register.
            for flag,reg,value,initial,treatment in [
                (f,0x83,v,w,"admit") for f in (0,1) for v in (0,0x9b,0x1ff) for w in (0,0x12345678,0xffffffff)
            ]+[(2,0x83,0x9b,0x1b,"candidate_denial"),(0,0x82,0x9b,0x1b,"candidate_denial"),
               (1,0x84,0x9b,0x1b,"candidate_denial"),(0,0x10083,0x9b,0x1b,"capture_only"),
               (1,0x83,0x9b,0x1b,"transport_refusal")]:
                observed=[];errors=[]
                @cbtype
                def transport(p,n,cmd):
                    try:
                        packet=ctypes.string_at(p,n)
                        expected=struct.pack("<HHBBHHHBBBB",0x1a,16,0,0,0,flag,reg&65535,value&255,0,0,0)
                        require(n==16 and cmd==0x1a and packet==expected,"actual driver constructed packet")
                        if treatment in ("capture_only","transport_refusal"):
                            observed.append({"captured_only":True,"packet_sha256":sha(packet),"effects":0})
                            return -1
                        rc,response,final,events,steps=execute(own,entry,packet,initial)
                        if treatment=="candidate_denial":
                            require(rc==0xffffffff and response==packet and final==initial and not events,"denial side effect")
                            observed.append({"candidate_denied":True,"effects":0,"steps":steps});return -1
                        answer=bytearray(packet);struct.pack_into("<H",answer,0,0x801a)
                        if flag==0:answer[12]=initial&255
                        require(rc==0 and response==answer,"independent response")
                        require(final==(initial if flag==0 else value&255),"scratch register final")
                        require(events==([("read",None)] if flag==0 else [("write",value&255)]),"scratch register access")
                        ctypes.memmove(p,response,n)
                        observed.append({"candidate_completed":True,"response_sha256":sha(response),"effects":len(events),"steps":steps})
                        return 0
                    except Exception as e:
                        errors.append(str(e));return -1
                val=ctypes.c_uint32(value);mutex=ctypes.c_int()
                ret=lib.fixture_call(flag,reg,ctypes.byref(val),transport,ctypes.byref(mutex))
                require(not errors and len(observed)==1 and mutex.value==1,"source slice callback/lock: "+str(errors))
                expected_val=(initial&255 if flag==0 else value&255) if treatment=="admit" else value
                require(ret==(0 if treatment=="admit" else -5) and val.value==expected_val,"actual driver return/value")
                report["cases"].append({"action":flag,"index":hex(reg),"input":hex(value),"initial":hex(initial),
                    "treatment":treatment,"driver_return":ret,"driver_output":hex(val.value),"fixture_mutex_balanced":True,
                    "observation":observed[0]})
        require(len(report["cases"])==23,"case count")
        report["verdict"]="PASS_COMPILED_DRIVER_SLICE_TO_INDEPENDENT_ARM"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="cases"},sort_keys=True))
    print("driver cases:",len(report["cases"]))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
