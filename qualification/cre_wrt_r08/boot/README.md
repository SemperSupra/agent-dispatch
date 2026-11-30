# R08 target-DTB differential boot experiment

Run the same Debian Linux armhf kernel and initrd, Cortex-A15, and QEMU 8.x `virt` machine twice. First with QEMU-generated DTB (control, require Linux/GIC/clocksource/init), second with **real Linux v6.12 Linksys Rango DTB** compiled by R04. Record serial evidence, QEMU version, target DTB hash, and downloaded kernel hashes.

This is an incompatibility probe only: QEMU `virt` has a different DRAM map, UART, interrupt controller, PCIe, NAND and Marvell peripherals. A silent target boot **cannot identify any specific register or first fault** and cannot be called target firmware execution. QEMU device mapping shall not be trusted from the source device tree alone. No physical NIC, RF, flash or secrets.

Next: correlate the first actual exception or register transaction with Armada driver/DT evidence; add trace-first virtual devices before claiming F1. The Debian installer `current` URLs are mutable; image hashes are always captured and should be pinned to exact immutable artifacts in a promoted boot campaign.
