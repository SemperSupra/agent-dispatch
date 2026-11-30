# CRE WRT R05 — Real ARM QEMU device topology comparison

This is a direct comparison between the **compiled upstream Linux WRT3200ACM Rango device tree** and the **QEMU ARM virt-machine device tree**, both built on the same public Ubuntu runner.

Acceptance: source/build integrity, QEMU ARM DTB emitted from a real QEMU executable, machine-readable target and virtual compatible-node sets, explicit incompatible/unknown capabilities, and a negative assertion that QEMU does not claim to be a Linksys board.

**No source-derived overlap is equivalent to driver-operational compatibility.** A shared compatible establishes only a name match. A missing compatible is a model-coverage gap; no register-level virtual device is accepted by this job. The previously qualified generic TCP over E1000 is not evidence of the Armada Ethernet MAC/switch. Do not broaden F0 into F1/F2. These results set the order for subsequent real ARM firmware boot / MMIO tracing, serial, clocks/IRQ, GPIO/I2C and NAND virtual models.
