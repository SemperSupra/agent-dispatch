# CRE R09 actual Cortex-A9 SCU donor model experiment

The actual QEMU 8.2.2 source defines `TYPE_A9_SCU` in `hw/misc/a9scu.c` and instantiates it inside the `vexpress-a9` `TYPE_A9MPCORE_PRIV` complex at physical base `0x1e000000`. The WRT3200's Armada 385 device tree describes a Cortex-A9 SCU at a **different physical bus address**. We need to qualify model reuse before proposing address changes.

Public Actions launches `qemu-system-arm -M vexpress-a9 -cpu cortex-a9 -smp 2` paused with no disk, NIC, firmware, or physical I/O. A loopback-only GDB RSP probe explicitly enables **physical memory** debug mode, reads actual SCU control/config registers, writes the control enable bit and restores it. All results, exact QEMU version and denials are emitted as structured evidence.

The concrete expected two-core SCU configuration value is 0x31 according to QEMU `hw/misc/a9scu.c` (configuration = ((1 << n)-1)<<4 | (n-1)). The fixture expects reset control 0 and enabled control 1. Unknown accesses, configuration writes and out-of-range control values are blocked by an explicit CRE fixture policy **before GDB**.

This qualifies actual QEMU SCU MMIO read/write behavior only. GDB is privileged and must not be exposed directly to untrusted actors. This is **not yet a transplanted SCU in an Armada 385 machine**, not a WRT firmware boot, and not native CRE integration. No mutation of real hardware, RF, NAND, or firmware is permitted.

Next: compare address-window semantics and CPU init ordering against pinned Armada 38x DTS and Linux SCU source; introduce the existing QEMU A9 SCU model into a disposable Armada-compatible virtual board or a source-backed high-fidelity adapter. Do not take a diagnostic GIC/MPIC/SCU-disabled DTB as a substitute for the real board.
