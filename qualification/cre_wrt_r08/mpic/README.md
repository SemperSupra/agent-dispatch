# R08 Marvell MPIC early-boot fault isolation

This experiment starts with the validated **real Linksys Rango DTS** and reproduces the exact GIC abort; it then applies the previously qualified non-flashable QEMU GIC binding substitute and reproduces the Marvell MPIC abort. Finally it disables the **MPIC DTB node only** and repeats the same public Debian Linux ARM kernel/virt machine, capturing the next real boot outcome.

**Scope limitations:** Disabling a physical interrupt controller is emphatically *not* emulating its registers, interrupts, power behavior or driver. The resulting DTB is not suitable for hardware and is never flashed or shipped. Subsequent boot progress only diagnoses ordering/dependencies; it does not demonstrate target firmware functionality. A successful software init is not evidence of valid LAN/WLAN functionality or production compatibility.

If the MPIC fault persists, the exact blocker remains; no acceptance. Keep original/GIC-adapted/MPIC-disabled logs and image identities together to avoid false equivalence.
