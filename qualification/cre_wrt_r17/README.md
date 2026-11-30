# R17 — Source-grounded Armada CESA/XOR accelerator vantages, adopted by existing MAF

The public workcell retrieves **six exact Linux v6.12 GPL driver and device-tree files** by immutable upstream Git commit `adc218676eef25575469234709c2d87185ca223a`, with an independently pinned Git blob SHA-1 for every file, a separate SHA-256 for the exact downloaded bytes, and bounded source-file size. It does not execute fetched source or external install scripts.

Source paths:
- `drivers/crypto/marvell/cesa/{cesa.c,cesa.h,tdma.c}`
- `drivers/dma/{mv_xor.c,mv_xor.h}`
- `arch/arm/boot/dts/marvell/armada-38x.dtsi`

It recovers a source-based observability ladder: CESA crypto TDMA source/destination/length/next/control/error and interrupt/status, XOR DMA ownership bit, two DMA engine nodes and their interrupt sources. These are **target family F0 source oracles**. The enabled physical router, real driver function mapping, actual DMA execution, emulated accelerator, and externally verified side effects remain UNKNOWN. Full register/interrupt/MBUS details require exact target DTB and instruction evidence.

The exact file bundle is **actually adopted** with the pre-existing `SemperSupra/model-artifact-foundry` offline `tools/adopt_local_artifact.py` at pin `6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6`. The workcell repeats adoption and requires byte-identical content-manifest identity; an altered source blob is rejected by independent source pin and a symlink is rejected by MAF itself. Output is only source hash/identity and derived sensor contract, not full source or proprietary firmware bytes.

**Do not conflate:** source Git blob ID, raw SHA-256, canonical MAF content-manifest digest, OCI registry digest, accelerator model validation, and CRE producer/native runtime acceptance. No OCI publication/promotion or consumer digest selection occurs. Source is GPL and the local-only declaration intentionally leaves public dissemination disabled until separately reviewed.

**Source owner and DLE:** Foundry private issue #43 owns candidate/custody/provenance, CRE producer #4 owns sensor/actuator interfaces and execution admission, WRT consumer #19 owns target hardware use and the next actual CESA/XOR model. Reuse established Jetson GPU R8 in-model/QTest dual witnesses as an architecture donor, not proof that Armada accelerators work in QEMU.
