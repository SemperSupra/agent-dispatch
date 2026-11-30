# CRE Virtual Motherboard R04 — source-driven WRT3200 inventory

The first real public-GHA experiment compiles the exact Linux v6.12 device tree for `linksys,rango` using a constrained recursive public source include fetch and `cpp` + `dtc`, then inventories the **compiled DTB** with `fdtget`. It emits immutable source hashes, node compatibilities, enabled/disabled distinctions, register and interrupt cells and a device-model gap ledger.

**Strict scope:** Compiling a real source DTB does not emulate the Armada processor or any MMIO, flash, Ethernet, radio or peripheral behavior. All nodes are reported as F0 source inventory only; `qemu_model_verified=false`. No raw vendor firmware, secrets, physical endpoints or RF functions.

Next gates: (1) independently correlate generated inventory with original vendor/OpenWrt DTBs, (2) evidence-backed QEMU model reuse matrix / dependency graph, (3) admit a minimal serial/GIC/timer/GPIO board foundation and show a **real** firmware boot with bounded MMIO trace, (4) add NAND/MDIO/switch/PCIe/SDIO only when demanded by actual boot and driver traces. The public synthetic networked QEMU run R03 is a useful transport oracle but not evidence of target silicon support.

Safe controls: bounded download count and size, public Linux source pinned to immutable version tag, no physical actuation, public Linux runner only. If upstream files change unexpectedly, source SHA manifests reveal drift.
