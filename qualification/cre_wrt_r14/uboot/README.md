# R14 actual Armada 385 / 88F6820 U-Boot source and binary donor

QEMU does not provide a WRT3200 Armada385 machine out of the box. Mainline U-Boot has a real Armada 385/388 reference-board configuration `db-88f6820-gp_defconfig` at upstream tag `v2025.01`, immutable commit `6d41f0a39d6423c8e57e92ebbe9f8c0333a63f72`. It includes source paths for the U-Boot `mvebu` SoC initialization, SPL, Marvell Ethernet NETA and MDIO, PCIe, SATA, NS16550 UART and MMC.

This public GH Actions experiment **actually cross-compiles** the documented donor to ARM binary `u-boot` and `u-boot.bin`, and SPL when available. It verifies source revision, reference defconfig, architecture, cross compiler, derived SHA256 bytes and bounded ARM ELF symbol inventory. Compiled executable bytes remain only on the ephemeral public runner.

**Do not claim this U-Boot binary is the Linksys WRT3200 OEM U-Boot.** Its device tree is the Marvell reference `armada-388-gp`, not `linksys,rango`. Differences include RAM, flash, switch, Ethernet, LEDs and boot/rollback slots; the configuration cannot be flashed safely to a consumer router. A successful source build establishes a donor whose code and register dependencies can be inspected and selectively adapted to our disposable QEMU virtual motherboard.

Future gate: select boot primitives that overlap exact WRT 88F6820/Armada385 Linux DT; use QEMU ARM to observe actual instruction/interrupt/flash loader behavior before promoting hardware compatibility. No physical device, flash, calibration or RF permissions.
