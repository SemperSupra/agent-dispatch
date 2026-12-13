#!/usr/bin/env python3
"""Source-grounded milestone extraction, not driver execution or firmware admission."""
import hashlib
import json
import pathlib
import subprocess
import sys

REV="7fbefcbf4b39643ab414454e6e4154865b333757"
ROOT="https://raw.githubusercontent.com/OE4T/linux-nvgpu/"+REV+"/"
PINS={
    "poweron":("drivers/gpu/nvgpu/gk20a/gk20a.c","10c1d5a5c2476ddb35973ee7625593241955527a"),
    "hal":("drivers/gpu/nvgpu/gm20b/hal_gm20b.c","ffbe35e308e750281528c37fa8e6fbbd2ba9dd02"),
    "gr":("drivers/gpu/nvgpu/gm20b/gr_gm20b.c","23950ed1675d50d17cf6542c0e1848b68ccae63d"),
}
def need(ok,message):
    if not ok: raise ValueError(message)
def blob(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
def get(key,root):
    path,pin=PINS[key]
    p=root/(key+".c")
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",ROOT+path,"-o",str(p)],check=True)
    raw=p.read_bytes()
    need(blob(raw)==pin,key+" source pin")
    return raw.decode()
def ordered(source,signature,anchors):
    need(source.count(signature)==1,"function signature")
    base=source.index(signature)
    pos=base
    rows=[]
    for label,needle in anchors:
        nxt=source.find(needle,pos)
        need(nxt>=pos,"missing ordered anchor "+label)
        rows.append({"stage":label,"line":source.count("\n",0,nxt)+1,"anchor":needle})
        pos=nxt+len(needle)
    return rows
root=pathlib.Path(sys.argv[1])
root.mkdir(parents=True,exist_ok=False)
p,h,g=(get(k,root) for k in ("poweron","hal","gr"))
power=ordered(p,"int gk20a_finalize_poweron(struct gk20a *g)",[
 ("page_directory_cache","nvgpu_pd_cache_init(g)"),
 ("falcon_software_init","nvgpu_flcn_sw_init(g, FALCON_ID_PMU)"),
 ("bus","g->ops.bus.init_hw(g)"),
 ("privileged_ring","g->ops.priv_ring.enable_priv_ring(g)"),
 ("clock_support","g->ops.clk.init_clk_support(g)"),
 ("fifo_reset","g->ops.fifo.reset_enable_hw(g)"),
 ("ltc","nvgpu_init_ltc_support(g)"),
 ("memory_management","nvgpu_init_mm_support(g)"),
 ("fifo_support","gk20a_init_fifo_support(g)"),
 ("interrupt_enable","g->ops.mc.intr_enable(g)"),
 ("fuse_status","g->ops.fuse.fuse_status_opt_tpc_gpc(g, 0)"),
 ("graphics_enable","gk20a_enable_gr_hw(g)"),
 ("conditional_pmu_microcode","g->ops.pmu.prepare_ucode(g)"),
 ("conditional_acr_bootstrap","g->acr.bootstrap_hs_acr(g, &g->acr, &g->acr.acr)"),
 ("conditional_pmu_support","nvgpu_init_pmu_support(g)"),
 ("graphics_support","gk20a_init_gr_support(g)"),
 ("thermal_support","nvgpu_init_therm_support(g)"),
 ("characteristics","g->ops.chip_init_gpu_characteristics(g)"),
])
hal=ordered(h,"int gm20b_init_hal(struct gk20a *g)",[
 ("firmware_dma_bootstrap","__nvgpu_set_enabled(g, NVGPU_GR_USE_DMA_FOR_FW_BOOTSTRAP, true)"),
 ("fuse_security_check","gops->fuse.check_priv_security(g)"),
 ("refusal","return -EINVAL; /* Do not boot gpu */"),
 ("secure_branch","if (nvgpu_is_enabled(g, NVGPU_SEC_PRIVSECURITY))"),
 ("secure_prepare","gops->pmu.prepare_ucode = prepare_ucode_blob"),
 ("secure_wpr","gops->pmu.init_wpr_region = gm20b_pmu_init_acr"),
 ("secure_ctxsw","gops->gr.load_ctxsw_ucode = gr_gm20b_load_ctxsw_ucode"),
 ("nonsecure_branch_prepare","gops->pmu.prepare_ucode = nvgpu_pmu_prepare_ns_ucode_blob"),
 ("nonsecure_ctxsw","gops->gr.load_ctxsw_ucode = gr_gk20a_load_ctxsw_ucode"),
])
gr=ordered(g,"static void gr_gm20b_load_gpccs_with_bootloader(struct gk20a *g)",[
 ("gpccs_bootloader_info","&g->ctxsw_ucode_info.gpccs"),
 ("fecs_mailbox","gr_fecs_ctxsw_mailbox_r(7)"),
 ("gpccs_mailbox","gr_gpccs_ctxsw_mailbox_r(7)"),
 ("gpccs_start","/*start gpccs */"),
 ("fecs_start","/* start fecs */"),
])
# Refuse missing source anchors and a reordered dependency rather than infer
# that generic HAL test success demonstrates original device power-on.
def refused(fn):
    try: fn()
    except ValueError: return True
    raise ValueError("negative accepted")
neg={
 "missing_anchor":refused(lambda:ordered(p,"int gk20a_finalize_poweron(struct gk20a *g)",[("missing","R80_NOT_A_DRIVER_CALL()")])),
 "reordered":refused(lambda:ordered(p,"int gk20a_finalize_poweron(struct gk20a *g)",[
   ("last","g->ops.chip_init_gpu_characteristics(g)"),("first","nvgpu_pd_cache_init(g)")])),
 "changed_blob":blob(p.encode()+b" ")!=PINS["poweron"][1],
}
need(all(neg.values()),"negative controls")
result={"classification":"PASS","scope":"pinned original public driver source dependency audit only",
        "source_revision":REV,"source_blobs":{k:{"path":v[0],"git_blob":v[1]} for k,v in PINS.items()},
        "ordered_poweron_anchors":power,"hal_security_branches":hal,"graphics_microcontroller_anchors":gr,
        "negative_controls":neg,"conditional_paths_not_observed":True,
        "guest_driver_executed":False,"firmware_binaries_acquired":False,
        "hardware_fuse_or_security_state_changed":False,
        "next_observation":"First actual driver probe and power-on call frontier; use original conditionals and refusals, not fabricated successful hardware state."}
(root/"result.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("R80_DRIVER",json.dumps(result,sort_keys=True))
