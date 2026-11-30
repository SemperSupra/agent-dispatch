# CRE R19 — Reusable accelerator vantage projection without confusing fidelity

This consumer-facing, additive instrumented-runtime qualification reuses two **already accepted but entirely separate** public evidence producers:

- Real **QEMU Tegra GPU model** with two independent stopped-guest QTest sessions proving modeled GPU GPFIFO→GMMU→guest-memory effects and GPU→host1x syncpoint behavior. Source-concordance and external spoof controls are re-evaluated using the **existing** `qualification/cre_jfl_r8/accelerator_vantage_reduce.py` helper. This does **not** execute original NVIDIA proprietary firmware, shader microinstructions or physical Jetson GPU.
- Source-backed **Go CESA TDMA fixture** with three separate semantic layers (host-issued MMIO, synthetic device model, in-process guest-memory readback). Its Foundry identity is independently checked against the **actual previous public MAF adoption receipt**. It is *not* a running QEMU CESA model or a physical Marvell cryptographic engine.

The reducer exports exactly three typed observation loci with different, immutable MAF content-manifest digests, different sessions, source run IDs, explicit fidelity/class labels and a strict `single_device_or_shared_execution=false` guard. It repeats tampered GPU external RAM, forged CESA memory readback, and synthetic-to-hardware-fidelity promotion attacks, rejecting each. There is no new scheduler, artifact tracker, firmware downloader or source of mutable approval.

**Evidence semantics:** real QEMU source-model and external QTest observations are stronger *software model* proof than a standalone Go simulation. Neither proves hardware silicon behavior. Cross-product comparability is a normalized schema, **not** correlated causal execution across two unrelated devices/runs. No current native CRE workspace API/actor membrane is connected; this artifact is a consumer proposal for the authoritative CRE `cre.products/1` extension.

Human CLI: `python3 qualification/cre_wrt_r19/accelerator_projection.py --gpu ... --cesa ... --maf ... --out ...`. Machine output: `portable-accelerator-vantages.json`. Agents must inspect `claim_ceiling`, each `execution`, `maf_content_manifest` and the negative controls before using the evidence. No physical router, Jetson, RF, NAND, driver mutation or artifact OCI publication is performed.
