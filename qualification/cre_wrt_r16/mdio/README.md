# R16 switch MDIO source-grounded contract fixture (not real switch emulator)

This bounded Go synthetic register fixture uses the **exact** public Linux v6.12 `mv88e6xxx` 88E6352 chip definition:

- 7 switch ports mapped to MDIO/SMI addresses `0x10`–`0x16`; 5 internal PHYs and Global 1 / Global 2 at `0x1b` / `0x1c`.
- Port switch ID register `0x03` with masked product value `0x3520`. The 4-bit device revision is an **explicit synthetic parameter**, not a known WRT silicon revision.
- Port-based VLAN map register `0x06`; Default PVID register `0x07`. Synthetic state is deliberately zero-initialized and cannot be advertised as silicon power-on defaults.
- Global1 VTU operation `0x05` and ATU `0x0b` are source-known but **explicitly DENIED until behavioral models exist**. Unmodeled Global2, PHY, timing, forwarding, IRQ, QoS and ATU/VTU operation side effects are denied, not fabricated.

The emulator-like fixture accepts only scoped synthetic MDIO read/write with masks, reports sequential event receipts, rejects unmodeled ports and registered operations, and qualifies races/negative controls. It can be reused as CRE's early device-model contract shape.

**Fidelity ceiling:** Go unit tests are **NOT** actual QEMU device hardware, Linux kernel driver execution, real MDIO signaling, a verified switch dataplane, or authentic power-on register behavior. The archived vendor `qdSim.c` models an 88E6052 and must not be silently treated as an exact 88E6352 implementation. Promotion to F1 requires an actual guest Linux mv88e6xxx read of the synthetic port product ID through an attached bus model, and observed state effects from a real driver in QEMU.
