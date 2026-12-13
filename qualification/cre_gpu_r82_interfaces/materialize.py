#!/usr/bin/env python3
"""Materialize only pinned public driver functions for isolated CPU tests."""
import hashlib
import pathlib
import re
import subprocess
import sys
REV="7fbefcbf4b39643ab414454e6e4154865b333757"
ROOT="https://raw.githubusercontent.com/OE4T/linux-nvgpu/"+REV+"/drivers/gpu/nvgpu/"
PINS={
 "gr":("gk20a/gr_gk20a.c","1eda853652564d45fe5a92a7accc5aa3b5c5391c"),
 "grh":("gk20a/gr_gk20a.h","2cd6a4f697e2f0ddffd1a04732959efec327f0d8"),
 "hw":("include/nvgpu/hw/gm20b/hw_gr_gm20b.h","79ad32693afaaa137e6dd796f960753b6d9c76ab"),
 "pmufw":("common/pmu/pmu_fw.c","d71238a3128cafdccb063c7c4b0e9201b2774bdf"),
 "pmu":("common/pmu/pmu.c","82f6a8d6d7d790b4728676c4571551d35066eeb6"),
 "flcn":("include/nvgpu/flcnif_cmn.h","273da1e393d8824ca1865d57e79f491242c1f802"),
 "cmn":("include/nvgpu/pmuif/gpmuif_cmn.h","0989754aebca1fd704ea93ef2ea01d4a0d7577f3"),
 "init":("include/nvgpu/pmuif/gpmuif_pmu.h","0528bd6907679f28608325a71a2ee24a94d0d967"),
 "cmd":("include/nvgpu/pmuif/nvgpu_gpmu_cmdif.h","ce55f67d18e75ea962251dbbf5d6689eefcb2725"),
}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def get(k,root):
    path,pin=PINS[k]; p=root/(k+".source")
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",ROOT+path,"-o",str(p)],check=True)
    b=p.read_bytes()
    need(hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()==pin,"source pin "+k)
    return b.decode()
def extract(s,signature,semicolon=False):
    m=list(re.finditer(signature,s,re.M))
    need(len(m)==1,"unique signature "+signature)
    start=m[0].start(); pos=s.index("{",m[0].end()); depth=0
    # The pinned fragments contain no brace characters inside comments or strings.
    for i in range(pos,len(s)):
        if s[i]=="{":depth+=1
        elif s[i]=="}":
            depth-=1
            if depth==0:
                end=i+1
                if semicolon:
                    need(s[end:end+1]==";","missing terminator")
                    end+=1
                return s[start:end]
    raise ValueError("unclosed fragment")
def define(s,k):
    m=re.findall(r"^#define\s+"+re.escape(k)+r"\s+[^\n]+",s,re.M)
    need(len(m)==1,"macro "+k)
    return m[0]
def enum(s,k):
    m=[x.group(0) for x in re.finditer(r"enum\s*\{[^{}]*\};",s,re.S) if re.search(r"\b"+k+r"\b",x.group(0))]
    need(len(m)==1,"enum "+k);return m[0]
def fn(s,k):
    return extract(s,r"^(?:static\s+)?(?:inline\s+)?(?:int|void|u32)\s+"+k+r"\s*\(")
def struct(s,k):return extract(s,r"^struct\s+"+k+r"\s*(?=\{)",True)
def main(mode,root):
    root=pathlib.Path(root);root.mkdir(exist_ok=False,parents=True)
    if mode=="fecs":
        s,h,hw=[get(x,root) for x in ("gr","grh","hw")]
        pieces=[define(h,k) for k in ("GR_IDLE_CHECK_DEFAULT","GR_IDLE_CHECK_MAX","GR_FECS_POLL_INTERVAL")]
        pieces += [enum(h,k) for k in ("WAIT_UCODE_LOOP","GR_IS_UCODE_OP_EQUAL")]
        pieces += [struct(h,"fecs_method_op_gk20a")]
        pieces += [fn(hw,k) for k in ("gr_fecs_ctxsw_mailbox_r","gr_fecs_ctxsw_mailbox_clear_r","gr_fecs_ctxsw_mailbox_clear_value_f","gr_fecs_method_data_r","gr_fecs_method_push_r","gr_fecs_method_push_adr_f")]
        pieces += [fn(s,k) for k in ("gr_gk20a_ctx_wait_ucode","gr_gk20a_submit_fecs_method_op_locked")]
    elif mode=="pmu":
        s,p,fl,c,h,cmd=[get(x,root) for x in ("pmufw","pmu","flcn","cmn","init","cmd")]
        pieces=[define(c,k) for k in ("PMU_QUEUE_COUNT","PMU_COMMAND_QUEUE_HPQ","PMU_COMMAND_QUEUE_LPQ","PMU_MESSAGE_QUEUE")]
        pieces += [define(h,k) for k in ("PMU_QUEUE_COUNT_FOR_V3","PMU_QUEUE_COUNT_FOR_V4","PMU_QUEUE_COUNT_FOR_V5","PMU_QUEUE_HPQ_IDX_FOR_V3","PMU_QUEUE_LPQ_IDX_FOR_V3","PMU_QUEUE_MSG_IDX_FOR_V3","PMU_QUEUE_MSG_IDX_FOR_V5")]
        pieces += [define(fl,"PMU_DMEM_ALIGNMENT"),define(cmd,"PMU_UNIT_INIT"),enum(h,"PMU_INIT_MSG_TYPE_PMU_INIT"),struct(fl,"pmu_hdr"),define(fl,"PMU_MSG_HDR_SIZE")]
        pieces += [struct(h,"pmu_init_msg_pmu_v"+str(v)) for v in (1,3,4,5)]
        pieces += [fn(s,"get_pmu_init_msg_pmu_queue_params_v"+str(v)) for v in (1,3,4,5)]
        # Anchor the host init framing order, without executing the original
        # unbounded copy path. The guarded parser is an original fixture.
        pos=0
        for anchor in ("g->ops.pmu.pmu_msgq_tail(pmu, &tail, QUEUE_GET)","(u8 *)&msg->hdr, PMU_MSG_HDR_SIZE, 0)","msg->hdr.unit_id != PMU_UNIT_INIT","msg->hdr.size - PMU_MSG_HDR_SIZE","msg->msg.init.msg_type != PMU_INIT_MSG_TYPE_PMU_INIT","tail += ALIGN(msg->hdr.size, PMU_DMEM_ALIGNMENT)","g->ops.pmu.pmu_msgq_tail(pmu, &tail, QUEUE_SET)"):
            i=p.find(anchor,pos);need(i>=pos,"PMU source order "+anchor);pos=i+len(anchor)
    else: raise ValueError(mode)
    (root/"original.inc").write_text("\n\n".join(pieces)+"\n")
    print("SOURCE_FRAGMENT_SHA256",mode,hashlib.sha256((root/"original.inc").read_bytes()).hexdigest())
if __name__=="__main__":main(sys.argv[1],sys.argv[2])
