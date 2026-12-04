#!/usr/bin/env python3
"""Materialize guard candidate in R79 scratch tree only; never launch it."""
import hashlib
import json
import pathlib
import sys

def need(ok,message):
    if not ok: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()

root=pathlib.Path(sys.argv[1]).resolve()
lane=pathlib.Path(__file__).resolve().parent
gpu=root/"donor/hw/arm/tegra2/ahb/gpu/gpu.c"
include=gpu.with_name("cre_pcas_fixture.inc")
combined=(root/"combined.c").read_bytes()
prior=include.read_bytes()
need(sha(combined)=="f27691b80a73d1b955954a5525a74c9bc425a20b9e017a6972b297074e51c0e7","R79 combined source")
need(sha(prior)=="66b0600893a523b69b3cc24e147c678a82513cee853ed5aba3d6c640fc7fc993","R78 include")
s=combined.decode()
a='bool cre_pcas_enabled = qtest_driver() && !runstate_is_running() &&\n                            g_strcmp0(g_getenv("CRE_GPU_COMPUTE_FIXTURE"), "1") == 0;'
b='bool cre_pcas_enabled = cre_r80_mode(qtest_driver(), !runstate_is_running(),\n                            g_strcmp0(g_getenv("CRE_GPU_COMPUTE_FIXTURE"), "1") == 0,\n                            s->cre_r70_enabled, s->cre_r72_page);'
need(s.count(a)==1,"exact compute opt-in anchor")
s=s.replace(a,b,1)
p=prior.decode()
start=p.index("static bool cre_pcas_transfer(")
end=p.index("static void cre_r05_log(",start)
transfer=(lane/"transfer.inc").read_text()
need(p[start:end].count("tegra_gpu_translate_gmmu(")==1,"exact prior translation path")
p=p[:start]+transfer+"\n"+p[end:]
need(p.count("static bool cre_pcas_transfer(")==1,"single transfer")
need(s.count('DEFINE_PROP_BOOL("cre-r70-empty-runlist", tegra_gpu, cre_r70_enabled, false)')==1,"default off")
need(s.count('DEFINE_PROP_UINT64("cre-r72-runlist-page", tegra_gpu, cre_r72_page, 0)')==1,"default page")
need(s.count("cre_r72_observe(s, v);")==1 and s.count("s->cre_r70_blocked = true;")==1,"runlist nonempty guard")
need("return s->cre_r70_enabled ? -EINVAL : 0;" in s,"migration guard")
policy=(lane/"policy.inc").read_bytes()
# Stage only in the scratch donor, never edit the pinned source repositories.
gpu.write_text(s)
include.write_text(p)
gpu.with_name("cre_r80_policy.inc").write_bytes(policy)
result={"scope":"source-only fixed diagnostic transfer candidate",
        "gpu_sha256":sha(gpu.read_bytes()),"fixture_sha256":sha(include.read_bytes()),
        "policy_sha256":sha(policy),"prior_combined_sha256":sha(combined),
        "general_donor_gmmu_hardened":False,"general_fifo_hardened":False,
        "native_execution":"NOT_RUN","native_r75":"NOT_RUN","admission":False}
e=root/"evidence"
(e/"guard-source.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
# Retain the complete exact candidate include files, with no executable launch.
(e/"cre_pcas_fixture.inc").write_bytes(include.read_bytes())
(e/"cre_r80_policy.inc").write_bytes(policy)
print("R80_SOURCE",json.dumps(result,sort_keys=True))
