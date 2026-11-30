# R14 — Marvell 88E6352 source donors and correct emulation boundary

This public runner independently reads two authoritative sources: (1) MarvellEmbeddedProcessors/linux-marvell pinned DSDT QuarterDeck 3.3 at commit `c8ae519736bba6de02ace596b438f14d168648ae`, and (2) Linux mainline `v6.12` `mv88e6xxx` DSA driver. It compares exact port/global MDIO/SMI register numbers and confirms the exact 88E6352 switch product ID.

**Critical correction:** The archived source contains an actual `qdSim.c` register, ATU, VTU and interrupt simulator, but its own header says it simulates the **88E6052**, not the WRT3200's **88E6352**. We can harvest its interface and test primitives, but cannot adopt its register defaults, product identification, port topology or timing unchanged. The exact Linux 88E6352 driver remains the primary fidelity oracle. No assumption of a downloadable 88E6352 firmware payload is made; it is a managed Ethernet switch controlled through registers/MDIO, not another proven radio-style firmware target.

This experiment produces a F0 source crosswalk only. F1 must exercise a virtual 88E6352-compatible MDIO read and write using exact target 6352 register IDs, VLAN/ATU side effects and IRQ behavior under a real supported host-driver path. Fail closed on unsupported operations. No physical Ethernet, RF, vendor binary upload, or flash.
