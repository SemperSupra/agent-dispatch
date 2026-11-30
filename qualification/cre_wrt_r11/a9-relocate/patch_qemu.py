#!/usr/bin/env python3
"""One-line, exact-source CPU private-peripheral address change to QEMU v8.2.2.

This modifies a disposable QEMU vexpress-a9 donor, not the WRT firmware and
not a real Armada385 machine definition.
"""
import hashlib
import json
from pathlib import Path
import sys

QEMU_COMMIT="11aa0b1ff115b86160c4d37e7c37e6a6b13b77ea"
OLD="init_cpus(machine, cpu_type, TYPE_A9MPCORE_PRIV, 0x1e000000, pic,"
NEW="init_cpus(machine, cpu_type, TYPE_A9MPCORE_PRIV, 0xf100c000, pic,"

def main():
    if len(sys.argv)!=3:
        raise SystemExit("usage: patch_qemu.py vexpress.c receipt.json")
    source=Path(sys.argv[1]);output=Path(sys.argv[2])
    data=source.read_bytes()
    content=data.decode("utf-8")
    if content.count(OLD)!=1 or NEW in content:
        raise RuntimeError("source did not match exact pinned QEMU 8.2.2 callsite")
    replaced=content.replace(OLD,NEW)
    source.write_text(replaced,encoding="utf-8")
    report={
        "schema":"cre-qemu-a9-mpcore-relocation-source-r11-v1",
        "qemu_exact_source_commit":QEMU_COMMIT,
        "source_path":"hw/arm/vexpress.c",
        "sha256_before":hashlib.sha256(data).hexdigest(),
        "sha256_after":hashlib.sha256(source.read_bytes()).hexdigest(),
        "old_physical_base":"0x1e000000",
        "new_physical_base":"0xf100c000",
        "modified_callsite_count":1,
        "claim_ceiling":"DISPOSABLE_QEMU_VEXPRESS_PRIVATE_PERIPHERAL_RELOCATION_ONLY",
        "target_wrt_board_emulated":False
    }
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"source_patch":"ONE_EXACT_MATCH","sha256_after":report["sha256_after"]}))
if __name__=="__main__":
    main()
