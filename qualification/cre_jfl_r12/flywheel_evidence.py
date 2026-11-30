#!/usr/bin/env python3
"""Provenance-aware CRE/JFL improvement evidence from actual native public runs.

Do not assert generic CRE runtime adoption, physical Jetson liberation, or a
second-platform regression from one QEMU donor's first-failure and corrections.
"""
import argparse
import copy
import json
from pathlib import Path
import sys

SCHEMA="cre.jfl.experiment-improvement-ledger/1"
UBOOT="ffee852b39ab6b6b17490f07fba73480f99aca5a775aca036cab95042b751ca1"
QEMU="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
SOURCE_UBOOT="5508406582f6f7120dce0c4b3059819a41788db2"
SOURCE_QEMU="1e835d58bbf9ad818047ceba2257f1dcbda3911b"

def one(root,name):
    matches=[p for p in Path(root).rglob(name) if p.is_file()]
    if len(matches)!=1:raise ValueError("Expected exact one "+name+" from native artifact, got "+str(len(matches)))
    return json.loads(matches[0].read_text())

def verify(r9,r10,r11a,r11b):
    if (r9.get("schema")!="cre.jfl.nano-open-uboot-virtual-execution/1" or
        r9.get("pass") is not True or
        r9.get("verdict")!="ENTRY_TRANSLATED_BOOT_NOT_PROVEN" or
        r9.get("observed_uboot_banner") is not False or
        r9.get("open_uboot_sha256")!=UBOOT or r9.get("qemu_sha256")!=QEMU):
        raise ValueError("Real pre-handoff R9 source or negative observation contradicted")
    if len(r9.get("arms",[]))!=2 or r9["arms"][0].get("tcg_entry_pc_translated") is not False or r9["arms"][1].get("tcg_entry_pc_translated") is not True:
        raise ValueError("Original stopped/running CPU evidence incomplete")
    if (r10.get("schema")!="cre.jfl.nano-boot-handoff-sentinel/1" or
        r10.get("pass") is not True or
        r10.get("source",{}).get("u_boot_rev")!=SOURCE_UBOOT or
        r10.get("source",{}).get("tegra_qemu_rev")!=SOURCE_QEMU or
        r10.get("source",{}).get("macro_value")!="0x13578642" or
        r10.get("summary",{}).get("handoff_uart_banner") is not True or
        r10.get("summary",{}).get("handoff_uart_bytes",0)<32 or
        r10.get("summary",{}).get("handoff_reaches_alternate_early_branch") is not True or
        r10.get("summary",{}).get("handoff_reaches_no_magic_branch") is not False or
        not all(r10.get("checks",{}).values())):
        raise ValueError("Real source-defined R10 boot-handoff positive not admitted")
    for size,raw in ((512,r11a),(1024,r11b)):
        if (raw.get("schema")!="cre.jfl.post-banner-memory-census/1" or
            raw.get("pass") is not True or
            raw.get("source_uboot_commit")!=SOURCE_UBOOT or
            raw.get("source_qemu_commit")!=SOURCE_QEMU or
            raw.get("configured_memory_mib")!=size or
            raw.get("qmp_memory_size_summary",{}).get("base-memory")!=size*1048576 or
            raw.get("uboot_reported_dram")!="8 GiB (total 7.5 GiB)" or
            raw.get("observed_uboot_banner") is not True or
            raw.get("observed_interactive_prompt") is not False or
            len(raw.get("host_time_samples",[]))!=4):
            raise ValueError("R11 independent source-contradiction/serial evidence missing")
    if r11a.get("exact_guest_firmware_sha256")!=UBOOT or r11b.get("exact_emulator_sha256")!=QEMU:
        raise ValueError("Cross-run immutable subject identity mismatch")
    return {
       "question":"Can a source-built GPL Nano U-Boot image reach UART under pinned Tegra QEMU?",
       "negative_evidence":"R9 original model entry translated, unchanged firmware, no U-Boot banner",
       "hypothesis":"Source-defined UBOOT_NOT_LOADED_FROM_SPL register X0 handoff is missing",
       "actuator":"12-byte original AArch64 shim writes X0=0x13578642 and branches to unchanged U-Boot ELF entry",
       "sensors":["QTest guest RAM","AArch64 TCG translated-block PCs","QEMU serial file","QMP CPU register sample"],
       "positive_evidence":"R10 source-defined branch + U-Boot banner from same exact GPL firmware",
       "critic_scope":"Cross-run source and effect fields rechecked from actual GitHub Actions artifacts",
       "remaining_failure":"R11 U-Boot self-report DRAM 8GiB despite QMP configurations 512/1024MiB, no prompt by 6s",
       "cross_platform_regression":"NOT_RUN",
       "generic_cre_code_improvement":"NOT_YET_ADMITTED",
       "physical_hil":"NOT_RUN",
       "useful_result":"SOURCE_BACKED_SOFTWARE_MODEL_BOOT_HANDOFF_RECOVERED",
       "full_flywheel_accepted":False,
       "clock_or_event_loss_measured":False,
       "performance_goodput_measured":"UNKNOWN"
    }

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ("r9","r10","r11_512","r11_1024","out"):
        ap.add_argument("--"+key.replace("_","-"),type=Path,required=True)
    a=ap.parse_args()
    a.out.mkdir(exist_ok=True)
    result={"schema":SCHEMA,"pass":False,"scope":"PUBLIC_NATIVE_EVIDENCE_REPLAY",
            "physical_jetson_observed":False,"live_cre_runtime_connected":False,
            "full_cre_improvement_flywheel_accepted":False}
    try:
        r9=one(a.r9,"verdict.json")
        r10=one(a.r10,"handoff-verdict.json")
        a512=one(a.r11_512,"verdict.json")
        a1024=one(a.r11_1024,"verdict.json")
        evidence=verify(r9,r10,a512,a1024)
        mutants=[]
        def must_refuse(name,change):
            copies=[copy.deepcopy(x) for x in (r9,r10,a512,a1024)]
            change(copies)
            try:verify(*copies)
            except (ValueError,RuntimeError) as exc:
                mutants.append({"case":name,"rejected":True,"reason":str(exc)[:150]})
            else:
                mutants.append({"case":name,"rejected":False,"reason":"FALSE_ACCEPT"})
        must_refuse("original_no_banner_hidden",lambda d:d[0].update(observed_uboot_banner=True))
        must_refuse("forgotten_handoff_sentinel",lambda d:d[1]["source"].update(macro_value="0x0"))
        must_refuse("r10_positive_banner_forged",lambda d:d[1]["summary"].update(handoff_uart_banner=False))
        must_refuse("uboot_same_bytes_substitution",lambda d:d[0].update(open_uboot_sha256="0"*64))
        must_refuse("qemu_cross_revision_spoof",lambda d:d[1]["source"].update(tegra_qemu_rev="0"*40))
        must_refuse("r11_qmp_wrong_memory",lambda d:d[2]["qmp_memory_size_summary"].update({"base-memory":0}))
        must_refuse("r11_8gib_discrepancy_hidden",lambda d:d[3].update(uboot_reported_dram="1 GiB"))
        must_refuse("r11_false_full_prompt",lambda d:d[3].update(observed_interactive_prompt=True))
        must_refuse("r9_no_stopped_negative",lambda d:d[0]["arms"][0].update(tcg_entry_pc_translated=True))
        result.update({"evidence":evidence,"adversarial_mutations":mutants,
                       "native_source_runs":{"r9":46348013027,"r10":46349110453,
                                             "r11":46349541678},
                       "next_owner_action":"CRE/VHE owning general consumer + unrelated platform must qualify before full flywheel claim",
                       "pass":len(mutants)==9 and all(x["rejected"] for x in mutants)})
    except Exception as exc:
        result["error"]=str(exc)
    (a.out/"flywheel-evidence.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:result.get(k) for k in ("pass","native_source_runs","adversarial_mutations","error")},indent=2))
    return 0 if result["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
