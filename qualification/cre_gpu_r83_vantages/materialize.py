#!/usr/bin/env python3
"""Pin public source and materialize bounded host-side contracts, not firmware."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys

REV="7fbefcbf4b39643ab414454e6e4154865b333757"
ROOT="https://raw.githubusercontent.com/OE4T/linux-nvgpu/"+REV+"/drivers/gpu/nvgpu/"
PINS={
 "falcon":("gk20a/flcn_gk20a.c","fdcaef9b8f20b9dba2251c6f5d986f38fc345ac6"),
 "falconh":("include/nvgpu/falcon.h","4fc97ee853cb4fb5d09f52a758f52431a8ba797e"),
 "hw":("include/nvgpu/hw/gm20b/hw_falcon_gm20b.h","c5985685f65f1d167242d4b4887b45529ed0e423"),
 "pmuh":("include/nvgpu/pmu.h","fb1b0160a82bd2975cddaae3c9e4776f24fa522d"),
 "grh":("include/nvgpu/hw/gm20b/hw_gr_gm20b.h","79ad32693afaaa137e6dd796f960753b6d9c76ab"),
 "pmufw":("common/pmu/pmu_fw.c","d71238a3128cafdccb063c7c4b0e9201b2774bdf"),
 "cmn":("include/nvgpu/pmuif/gpmuif_cmn.h","0989754aebca1fd704ea93ef2ea01d4a0d7577f3"),
 "init":("include/nvgpu/pmuif/gpmuif_pmu.h","0528bd6907679f28608325a71a2ee24a94d0d967"),
 "flcnif":("include/nvgpu/flcnif_cmn.h","273da1e393d8824ca1865d57e79f491242c1f802"),
}
DONOR_REV="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
DONOR_BLOB="2f05a5331a33bff87cb0aac98a8e3773318b63e8"
DONOR_URL="https://raw.githubusercontent.com/yellows8/tegra_qemu/"+DONOR_REV+"/hw/arm/tegra2/ahb/gpu/gpu.c"
def need(ok,msg):
    if not ok: raise ValueError(msg)
def blob(b): return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def get_url(url,p,pin):
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",url,"-o",str(p)],check=True)
    b=p.read_bytes()
    need(blob(b)==pin,"source pin "+p.name)
    return b.decode()
def get(k,root):
    path,pin=PINS[k]
    return get_url(ROOT+path,root/(k+".source"),pin)
def block(s,pattern,semicolon=False):
    m=list(re.finditer(pattern,s,re.M))
    need(len(m)==1,"unique signature "+pattern)
    pos=s.index("{",m[0].end()); depth=0
    for i in range(pos,len(s)):
        if s[i]=="{":depth+=1
        elif s[i]=="}":
            depth-=1
            if depth==0:
                end=i+1
                if semicolon:
                    need(s[end:end+1]==";","terminator")
                    end+=1
                return s[m[0].start():end]
    raise ValueError("unclosed fragment")
def fn(s,k):
    return block(s,r"^(?:static\s+)?(?:inline\s+)?(?:int|void|u32|u16|bool)\s+"+k+r"\s*\(")
def define(s,k):
    m=re.findall(r"^#define\s+"+re.escape(k)+r"\s+[^\n]+",s,re.M)
    need(len(m)==1,"macro "+k)
    return m[0]
def struct(s,k): return block(s,r"^struct\s+"+k+r"\s*(?=\{)",True)
def enum(s,k): return block(s,r"^enum\s+"+k+r"\s*(?=\{)",True)

def falcon(root):
    s,h,hw,pmu,gr=[get(k,root) for k in ("falcon","falconh","hw","pmuh","grh")]
    pieces=[define(h,"FALCON_ID_"+k) for k in ("PMU","GSPLITE","FECS","GPCCS","NVDEC","SEC2","MINION")]
    pieces += [define(h,"FALCON_"+k+"_BASE") for k in ("NVDEC","PWR","SEC","FECS","GPCCS")]
    pieces += [define(pmu,"GK20A_PMU_DMEM_BLKSIZE2"),enum(h,"flcn_mem_type")]
    pieces += [fn(hw,"falcon_falcon_"+k) for k in ("hwcfg_r","hwcfg_imem_size_v","hwcfg_dmem_size_v","cpuctl_r","cpuctl_halt_intr_m","idlestate_r","idlestate_falcon_busy_v","idlestate_ext_busy_v","dmactl_r","dmactl_dmem_scrubbing_m","dmactl_imem_scrubbing_m")]
    pieces += [fn(s,k) for k in ("gk20a_is_falcon_cpu_halted","gk20a_is_falcon_idle","gk20a_is_falcon_scrubbing_done","gk20a_falcon_get_mem_size","gk20a_falcon_hal_sw_init")]
    donor=get_url(DONOR_URL,root/"donor.source",DONOR_BLOB)
    method=donor[donor.index("else if (offset == 0x409504)"):donor.index("else if ((offset == 0x409A10")]
    need("NOTE: Mailbox-ret values for sizes below are dummy values" in donor,"donor dummy marker")
    need("value == 0x00000038 || value == 0x00000038" in method,"donor duplicate context-switch clause")
    expected={"stop_ctxsw":"0x00000038U","start_ctxsw":"0x00000039U","discover_image_size":"0x00000010U"}
    for k,v in expected.items():
        need("return "+v+";" in fn(gr,"gr_fecs_method_push_adr_"+k+"_v"),"method constant "+k)
    need("flcn_core_rev" in h and "flcn_core_rev" not in s,"core revision source audit")
    audit={"classification":"SOURCE_GAPS_IDENTIFIED","scope":"pinned original host HAL versus original donor source only",
       "source_revision":REV,"donor_revision":DONOR_REV,"donor_blob":DONOR_BLOB,
       "dummy_context_size_mailbox":True,"duplicate_stop_start_condition":True,
       "original_method_ids":expected,
       "core_revision":"UNKNOWN_NO_PHYSICAL_OBSERVATION",
       "core_revision_assignment_in_selected_hal_source":False,
       "physical_memory_capacity":"UNKNOWN","native_donor_executed":False,
       "required_vantages":["driver_method","controller_state","independent_context_memory_effect"],
       "required_protector":"Do not treat a dummy mailbox response as observed firmware completion"}
    (root/"donor-gap.json").write_text(json.dumps(audit,indent=2,sort_keys=True)+"\n")
    print("R83_DONOR",json.dumps(audit,sort_keys=True))
    return pieces

def pmu(root):
    s,c,h,fl=[get(k,root) for k in ("pmufw","cmn","init","flcnif")]
    names=("GP10B","GV11B","GV10X","GPU_NEXT","GP10X","GM20B")
    pieces=[define(s,"APP_VERSION_"+k) for k in names]
    pieces += [define(c,k) for k in ("PMU_QUEUE_COUNT","PMU_COMMAND_QUEUE_HPQ","PMU_COMMAND_QUEUE_LPQ","PMU_MESSAGE_QUEUE")]
    pieces += [define(h,k) for k in ("PMU_QUEUE_COUNT_FOR_V3","PMU_QUEUE_COUNT_FOR_V4","PMU_QUEUE_COUNT_FOR_V5","PMU_QUEUE_HPQ_IDX_FOR_V3","PMU_QUEUE_LPQ_IDX_FOR_V3","PMU_QUEUE_MSG_IDX_FOR_V3","PMU_QUEUE_MSG_IDX_FOR_V5")]
    pieces += [struct(fl,"pmu_hdr"),*[struct(h,"pmu_init_msg_pmu_v"+str(v)) for v in (1,3,4,5)]]
    pieces += [fn(s,"get_pmu_init_msg_pmu_queue_params_v"+str(v)) for v in (1,3,4,5)]
    # Retain exact case labels and exact condition from the original function.
    # Only the queue-ABI binding assignments are projected; all unrelated HAL
    # callbacks are omitted. Do not execute or assert equivalence of full init.
    original=fn(s,"nvgpu_init_pmu_fw_ver_ops")
    def span(a,b):
        x=original.index(a); y=original.index(b,x+len(a))
        return original[x:y]
    def case_labels(a):
        return re.findall(r"^\s*case APP_VERSION_\w+:",a,re.M)
    field="g->ops.pmu_ver.get_pmu_init_msg_pmu_queue_params"
    def assignment(a,v):
        m=re.findall(re.escape(field)+r"\s*=\s*get_pmu_init_msg_pmu_queue_params_v"+str(v)+r"\s*;",a)
        need(len(m)==1,"queue binding "+str(v))
        # Verify the associated init pointer and managed-area getters match.
        for k in ("get_pmu_msg_pmu_init_msg_ptr","get_pmu_init_msg_pmu_sw_mg_off","get_pmu_init_msg_pmu_sw_mg_size"):
            need(re.search(r"g->ops\.pmu_ver\."+k+r"\s*=\s*"+k+"_v"+str(v)+r"\s*;",a),"associated binding "+k)
        return m[0]
    gp10b=span("case APP_VERSION_GP10B:","case APP_VERSION_GV11B:")
    gv=span("case APP_VERSION_GV11B:","case APP_VERSION_GP10X:")
    gp10x=span("case APP_VERSION_GP10X:","case APP_VERSION_GM20B:")
    gm=span("case APP_VERSION_GM20B:","default:")
    need(len(case_labels(gv))==3,"GV shared cases")
    m=re.search(r"if \(pmu->desc->app_version == APP_VERSION_GV10X \|\|\s*pmu->desc->app_version == APP_VERSION_GPU_NEXT\)\s*\{",gv)
    need(m,"exact conditional")
    pieces += [
        "static int project_queue_binding(struct nvgpu_pmu *pmu) {\n"
        "struct gk20a *g = pmu->g;\n"
        "switch (pmu->desc->app_version) {\n"+
        "\n".join(case_labels(gp10b))+"\n"+assignment(gp10b,1)+"\nbreak;\n"+
        "\n".join(case_labels(gv))+"\n"+m[0]+"\n"+assignment(gv,5)+"\n} else {\n"+assignment(gv,4)+"\n}\nbreak;\n"+
        "\n".join(case_labels(gp10x))+"\n"+assignment(gp10x,3)+"\nbreak;\n"+
        "\n".join(case_labels(gm))+"\n"+assignment(gm,1)+"\nbreak;\n"+
        "default: return -1;\n}\nreturn 0;\n}"
    ]
    need("err = -EINVAL;" in original[original.index("default:"):],"unknown version refusal source")
    return pieces

def main(mode,root):
    root=pathlib.Path(root);root.mkdir(exist_ok=False,parents=True)
    pieces=falcon(root) if mode=="falcon" else pmu(root) if mode=="pmu" else None
    need(pieces,"mode")
    path=root/"original.inc"
    path.write_text("\n\n".join(pieces)+"\n")
    print("R83_FRAGMENT",mode,hashlib.sha256(path.read_bytes()).hexdigest())
if __name__=="__main__":main(sys.argv[1],sys.argv[2])
