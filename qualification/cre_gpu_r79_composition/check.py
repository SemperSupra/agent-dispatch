#!/usr/bin/env python3
"""Source-only composition experiment; never build or execute the combined model."""
import hashlib
import json
import pathlib
import subprocess
import sys

def need(ok,message):
    if not ok: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def gitblob(raw): return hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
def checked(path,digest):
    p=pathlib.Path(path)
    need(gitblob(p.read_bytes())==digest,f"blob mismatch: {p.name}")
    return p

def main(root,r72,r05,r78,r53):
    root,r72,r05,r78,r53=map(lambda x:pathlib.Path(x).resolve(),(root,r72,r05,r78,r53))
    donor=root/"donor"
    need(subprocess.check_output(["git","-C",str(donor),"rev-parse","HEAD"],text=True).strip()=="1e835d58bbf9ad818047ceba2257f1dcbda3911b","donor pin")
    gpu=donor/"hw/arm/tegra2/ahb/gpu/gpu.c"
    raw=gpu.read_bytes()
    need(sha(raw)=="4d3229987dc395123b1a38adc750f826b01b90338d15ec77f2eae2690381fb69","donor bytes")
    baseline=root/"base.c";baseline.write_bytes(raw)
    a=root/"r72.c";a.write_bytes(raw)
    script=checked(r72/"qualification/cre_gpu_r72/apply.py","4021c3b8d74b54894091b9d169bb7d9ef17fa03c")
    checked(r72/"qualification/cre_gpu_r70/apply.py","d32957aa07344ca06b3362273cf99b12470a22da")
    checked(r72/"qualification/cre_gpu_r70/runlist.inc","f3d770eba322c16b8131951c8262762b9d541549")
    checked(r72/"qualification/cre_gpu_r72/observe.inc","d55d71261f289f94f64410737e41a8bcf0399649")
    checked(r72/"qualification/cre_gpu_r72/contract.inc","35bb19a1a1e28b6f189dc77533ff68fbdaf93164")
    subprocess.run([sys.executable,"-B",str(script),str(a)],check=True)
    need(sha(a.read_bytes())=="156f468f9ebb3b720b1d4f83abc35d3246ce17c79fb0ea0b2b2254398780ced6","R72 GPU source")
    q=r05/"qualification/cre_gpu_r01/qemu"
    checked(q/"pcas_fixture.inc","00aefda17413dd092952b16c73367a922b601e91")
    subprocess.run([sys.executable,"-B",str(checked(q/"prepare_compute_donor.py","81b478c26e6f2c64c683358d5c2a474be50a9d2a")),str(donor)],check=True)
    subprocess.run([sys.executable,"-B",str(checked(r05/"qualification/cre_gpu_r05/native_store/instrument_native_store.py","d7d032c7764bac3774b3bbdb798132feaf0b1690")),str(donor)],check=True)
    checked(r78/"qualification/cre_gpu_r78_native/compare_store.inc","39ba3c308524ad8a673bc31ed77b40d872a38912")
    subprocess.run([sys.executable,"-B",str(r78/"qualification/cre_gpu_r78_native/apply.py"),str(donor)],check=True)
    b=root/"r78.c";b.write_bytes(gpu.read_bytes())
    include=gpu.with_name("cre_pcas_fixture.inc").read_bytes()
    need(sha(b.read_bytes())=="9c6f7d601fca600479657d693c92a092664fdbbbc808c84cd33167437019b7bb","R78 GPU source")
    need(sha(include)=="66b0600893a523b69b3cc24e147c678a82513cee853ed5aba3d6c640fc7fc993","R78 include")
    p=subprocess.run(["git","merge-file","-p","--diff3",str(a),str(baseline),str(b)],capture_output=True,check=False)
    need(p.returncode in (0,1),"merge tool error")
    merged=root/"combined.c";merged.write_bytes(p.stdout)
    # R53 I2C is an independent file. Reapply exact prior source correction
    # only in this scratch tree and verify its known final source digest.
    i2c=donor/"hw/arm/tegra2/apb/i2c/i2c.c"
    subprocess.run([sys.executable,"-B",str(checked(r53/"qualification/cre_gpu_r53/apply_completion_candidate.py","2d88867162a6ff6afc6438485fbbdbcb3c88452d")),str(i2c)],check=True)
    need(sha(i2c.read_bytes())=="167464d1c088ddd3cc4c2d14fc945ab799b91356d7ac9c16ab70045308f6f4ba","R53 source")
    out={"classification":"CLEAN_TEXTUAL_MERGE" if p.returncode==0 else "TEXTUAL_CONFLICT",
         "source_only":True,"build":"NOT_RUN","native_composition":"NOT_RUN","native_r75":"NOT_RUN",
         "guest_driver":False,"physical_gpu":False,"admission":False,"merge_exit":p.returncode,
         "source_sha256":{"donor":sha(raw),"r72":sha(a.read_bytes()),"r78":sha(b.read_bytes()),
             "combined":sha(p.stdout),"r78_include":sha(include),"r53_i2c":sha(i2c.read_bytes())}}
    if p.returncode==0:
        s=p.stdout.decode();inc=include.decode()
        need("<<<<<<<" not in s and ">>>>>>>" not in s,"conflict marker")
        need(s.count('#include "cre_pcas_fixture.inc"')==1,"compute include")
        need(s.count('DEFINE_PROP_BOOL("cre-r70-empty-runlist", tegra_gpu, cre_r70_enabled, false)')==1,"R70 default off")
        need(s.count('DEFINE_PROP_UINT64("cre-r72-runlist-page", tegra_gpu, cre_r72_page, 0)')==1,"R72 default off")
        need(s.count('cre_r72_observe(s, v);')==1 and s.count('s->cre_r70_blocked = true;')==1,"R72 block path")
        need('qtest_driver() && !runstate_is_running()' in s and 'g_getenv("CRE_GPU_COMPUTE_FIXTURE")' in s,"QTest gate")
        need('g_getenv("CRE_GPU_NATIVE_STG")' in inc and 'g_getenv("CRE_GPU_R78_COMPARE")' in inc,"compute opt-ins")
        # Characterize, not repair: R72 runlist has a different authority and
        # memory admission policy from the older diagnostic compute adapter.
        qtest_gate=s[s.index("bool cre_pcas_enabled ="):s.index(";",s.index("bool cre_pcas_enabled ="))+1]
        transfer=inc[inc.index("static bool cre_pcas_transfer("):inc.index("static void cre_r05_log(")]
        out["gate_review"]={
            "r72_runlist_blocks_nonempty":True,
            "r78_uses_paused_qtest_opt_in":True,
            "qtest_gate_explicitly_checks_r70_or_r72":("cre_r70" in qtest_gate or "cre_r72" in qtest_gate),
            "r72_named_ram_and_bql_checks_present": 'memory_region_name(section.mr), "tegra.dram"' in s and "bql_locked()" in s,
            "r78_exact_address_and_page_extent": "(pa | offset) != expected_pa" in transfer and "offset + size > 0x1000" in transfer,
            "r78_transfer_explicit_named_ram_check": "memory_region_name(" in transfer,
            "r78_transfer_explicit_memory_only_dma_attr": ".memory = 1" in transfer,
            "r70_migration_refusal_present": "return s->cre_r70_enabled ? -EINVAL : 0;" in s,
            "same_instance_semantic_compatibility":"UNKNOWN",
            "production_or_runtime_admission":"NOT_ESTABLISHED",
        }
        need(out["gate_review"]["r72_named_ram_and_bql_checks_present"] and out["gate_review"]["r78_exact_address_and_page_extent"],"predecessor guards")
        out["next_gate"]="Resolve separate diagnostic authority/region/lifecycle boundaries before any combined native admission; retain default-off behavior and prove mutual exclusion or expressly scoped composition."
    evidence=root/"evidence"
    evidence.mkdir()
    (evidence/"result.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    # Keep only source fingerprints and textual diff, not compiled candidate.
    diff=subprocess.run(["diff","-u","--label","R72","--label","textual-combination",str(a),str(merged)],capture_output=True,check=False)
    need(diff.returncode in (0,1),"diff")
    (evidence/"composition.diff").write_bytes(diff.stdout)
    print("R79_COMPOSITION",json.dumps(out,sort_keys=True))
    # A conflict is a retained non-pass, never silently resolved.
    need(p.returncode==0,"textual conflict")

if __name__=="__main__":
    main(*sys.argv[1:])
