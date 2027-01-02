#!/usr/bin/env python3
"""Extend the pinned R82 source materializer with original FECS lifecycle functions."""
import hashlib
import importlib.util
import pathlib
import sys
def need(ok,msg):
    if not ok: raise ValueError(msg)
path=pathlib.Path(sys.argv[1]).resolve()
root=pathlib.Path(sys.argv[2]).resolve()
raw=path.read_bytes()
need(hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==sys.argv[3],"pinned materializer")
spec=importlib.util.spec_from_file_location("r82_pinned_materializer",path)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.main("fecs",root)
gr=(root/"gr.source").read_text()
hw=(root/"hw.source").read_text()
pieces=[m.fn(hw,k) for k in (
 "gr_fecs_method_push_adr_stop_ctxsw_v","gr_fecs_method_push_adr_start_ctxsw_v",
 "gr_fecs_method_push_adr_discover_image_size_v","gr_fecs_method_push_adr_discover_zcull_image_size_v",
 "gr_fecs_method_push_adr_discover_pm_image_size_v","gr_fecs_ctxsw_mailbox_value_pass_v",
 "gr_fecs_ctxsw_mailbox_value_fail_v")]
pieces += [m.fn(gr,k) for k in (
 "gr_gk20a_submit_fecs_method_op","gr_gk20a_ctrl_ctxsw","gr_gk20a_disable_ctxsw",
 "gr_gk20a_enable_ctxsw","gr_gk20a_init_ctx_state")]
out=root/"original.inc"
with out.open("a") as f: f.write("\n\n"+"\n\n".join(pieces)+"\n")
print("R84_FRAGMENT",hashlib.sha256(out.read_bytes()).hexdigest())
