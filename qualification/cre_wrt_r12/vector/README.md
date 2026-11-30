# R12 actual 88W8887 ARM exception-vector instruction rehosting

R11 recovered downloader record types 1/4/6 and five group-entry regions across public NXP SD8887 p189, p71 and p5 revisions; all five group first words match the ARM LDR PC exception vector pattern `0xE59FF01C`. This experiment uses exact R11 source pins and parsing functions (no copy of downloader record parser), reconstructs only each group's first contiguous loaded memory range, and executes **one actual ARM instruction** for each group with Unicorn 2.1.4.

Acceptance is exact machine-code execution that reads the vector literal at base+0x24 and transfers PC to the actual encoded target, with an observed instruction memory-read event. A separate ephemeral corrupted vector literal branches to an unmapped address and must produce a fetch-unmapped error; this protects against silently extending the mapped device model.

**Scope:** One real instruction per group does not prove complete ARM ISA usage, valid whole firmware entry, Bluetooth/WLAN group assignment, exact stock WRT firmware version, SDIO host commands, RTOS, PCIe interface, physical RF behavior or native CRE integration. No firmware bytes are committed or uploaded.

Next: follow the first bounded actual code block and recover firmware dispatcher/SDIO transport requirements under a permit-only memory and MMIO boundary. Source identities and firmware bytes remain transient.
