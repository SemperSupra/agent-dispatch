#!/usr/bin/env python3
"""Materialize exact public GM20B trace decoding functions, not firmware."""
import hashlib
import pathlib
import re
import subprocess
import sys
REV="7fbefcbf4b39643ab414454e6e4154865b333757"
ROOT="https://raw.githubusercontent.com/OE4T/linux-nvgpu/"+REV+"/drivers/gpu/nvgpu/"
PINS={
 "consumer":("gk20a/fecs_trace_gk20a.c","5c1c5e0e4da2b4dea8e2a9912043b65e505fa3eb"),
 "record":("include/nvgpu/fecs_trace.h","5dc35302de1fa97f1477cf5505ceefea442831f5"),
 "registers":("include/nvgpu/hw/gm20b/hw_ctxsw_prog_gm20b.h","6b5632a65842db0704ed0a262a986e2f22a6d21f"),
 "hal":("gm20b/hal_gm20b.c","ffbe35e308e750281528c37fa8e6fbbd2ba9dd02"),
 "flush":("gm20b/fecs_trace_gm20b.c","84772af581d142c51393cbe9fde20cb7ec692905"),
}
def need(ok,message):
    if not ok: raise ValueError(message)
def blob(b): return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def get(key,root):
    path,pin=PINS[key];p=root/(key+".source")
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",ROOT+path,"-o",str(p)],check=True)
    b=p.read_bytes();need(blob(b)==pin,"source pin "+key);return b.decode()
def extract(s,pattern,semi=False):
    m=list(re.finditer(pattern,s,re.M));need(len(m)==1,"signature "+pattern)
    start=m[0].start();p=s.index("{",m[0].end());depth=0
    for i in range(p,len(s)):
        if s[i]=="{":depth+=1
        elif s[i]=="}":
            depth-=1
            if depth==0:
                need(not semi or s[i+1:i+2]==";","semicolon")
                return s[start:i+1+int(semi)]
    raise ValueError("unclosed")
def main(root):
    root=pathlib.Path(root);root.mkdir(parents=True,exist_ok=False)
    s={k:get(k,root) for k in PINS}
    pieces=[extract(s["record"],r"^struct gk20a_fecs_trace_record\s*(?=\{)",True)]
    suffixes=("record_size_in_bytes_v","magic_value_hi_v_value_v","timestamp_hi_tag_m","timestamp_hi_tag_v",
              "timestamp_hi_tag_invalid_timestamp_v","timestamp_hi_tag_ctxsw_req_by_host_v",
              "timestamp_hi_tag_fe_ack_v","timestamp_hi_tag_fe_ack_wfi_v",
              "timestamp_hi_tag_fe_ack_gfxp_v","timestamp_hi_tag_fe_ack_ctap_v",
              "timestamp_hi_tag_fe_ack_cilp_v","timestamp_hi_tag_save_end_v",
              "timestamp_hi_tag_restore_start_v","timestamp_hi_tag_context_start_v")
    pieces += [extract(s["registers"],r"^static inline u32 ctxsw_prog_record_timestamp_"+name+r"\(") for name in suffixes]
    names=("record_ts_tag_invalid_ts_v","record_ts_tag_v","record_ts_timestamp_v","num_ts","is_valid_record")
    pieces += [extract(s["consumer"],r"^(?:u32|u64|int|bool) gk20a_fecs_trace_"+name+r"\(") for name in names]
    need("NVGPU_FECS_TRACE_FEATURE_CONTROL, false" in s["hal"],"feature-control condition")
    need("#ifdef CONFIG_GK20A_CTXSW_TRACE" in s["hal"],"compile condition")
    for anchor in ("gr_fecs_mailbox1_r()","gr_fecs_mailbox0_r()","g->ops.mm.fb_flush(g)","nvgpu_wmb()","gk20a_fecs_trace_set_read_index(g, read)"):
        need(anchor in s["consumer"],"trace consumer anchor "+anchor)
    need("gr_fecs_method_push_adr_write_timestamp_record_v()" in s["flush"],"flush method")
    b=("\n\n".join(pieces)+"\n").encode();(root/"original.inc").write_bytes(b)
    print("R83_FECS_SOURCE",hashlib.sha256(b).hexdigest())
if __name__=="__main__":main(sys.argv[1])
