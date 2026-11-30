# CRE WRT R10 — Rango SCU/MPIC address translation

This experiment takes the real Linux v6.12 `armada-385-linksys-rango` compiled DTB, not hand-written address assumptions. It evaluates the nested `ranges` for `/soc/internal-regs` and `/soc` to recover CPU physical mappings for the Cortex-A9 SCU, global timer, private timer, GIC and Marvell MPIC.

The previously qualified QEMU donor SCU resides at `0x1E000000` under `vexpress-a9`. The Linksys board describes the same **ARM SCU compatible** under the Marvell internal-regs MBUS window at another address. A shared `compatible` string does not establish a model relocation or whole-device compatibility.

This qualifies target-specific address discovery only (F0). QEMU mapping/adaptation must be independently implemented and executed; no zero-mapped registers, unknown peripheral replies, physical DUT, RF or flash actions are admitted.
