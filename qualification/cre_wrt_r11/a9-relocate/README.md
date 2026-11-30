# R11 — Reusing the real Cortex-A9 QEMU private-peripheral complex at Rango addresses

Previous public evidence established:
- Real Rango Linux v6.12 DTS maps SCU at CPU physical `0xF100C000`, global timer `0xF100C200`, private timer `0xF100C600`, GIC distributor `0xF100D000`.
- QEMU's exact `v8.2.2` `a9mpcore` models those ARM Cortex-A9 private peripherals together, at offsets `0,0x200,0x600,0x1000`.
- Real stock QEMU `vexpress-a9` two-core SCU behavior was qualified by public run 46333639147 at base `0x1E000000`.

This public-only experiment checks out exact QEMU commit `11aa0b1ff115b86160c4d37e7c37e6a6b13b77ea`, changes **one exact source callsite** in `hw/arm/vexpress.c` to instantiate the existing A9MPCore private-peripheral container at `0xF100C000`, builds a disposable local QEMU ARM executable, and reads/writes its real SCU via paused loopback GDB in physical-address mode. The old donor SCU base must not still return the two-core configuration. All source hashes, emulator build identity, real MMIO effects and denial receipts are retained.

**Strict limitations:** This is a **patched vexpress-a9 donor, NOT an Armada385/WRT3200 machine**. GIC IRQ routing, physical RAM mapping, NAND, serial, PCIe, SDIO, Ethernet/DSA, clocks and bootloader remain unqualified. The one-line patch is a hardware interface research experiment, not an accepted platform or device firmware image. QEMU GDB is privileged and is only used on the disposable local runner. No physical devices, RF, calibration or firmware flashing.

Promotion must demonstrate real target Linux or firmware instruction execution through the relocated QEMU MMIO with consistent IRQ/timer behavior; separate Rango motherboard fidelity gates remain necessary.
