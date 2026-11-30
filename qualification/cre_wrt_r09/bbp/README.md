# R09 88W8964 actual firmware-bound BBP MMIO rehosting

The actual public 88W8964 9.3.2.12 firmware is fetched transiently from a specific pinned upstream Git commit and verified against the independently accepted exact 451,040-byte SHA256. The Marvell downloader framing is reconstructed into its two observed load-address regions, and Unicorn 2.1.4 executes **real firmware ARM instructions**, beginning at two previously recovered BBP MMIO helpers:

- Firmware helper 0x7bf0 is the candidate BBP read path.
- Firmware helper 0x7c14 is the candidate BBP write path.
- BBP register index 0x83 corresponds to the mapped MMIO address 0xA000420C, linked by earlier target-binary analysis to the radar enable bit 0x80.

Tests provide two distinct MMIO read values and a bounded write, record instruction addresses and actual MMIO load/store events, and reject unknown memory accesses rather than zero mapping arbitrary peripherals. Full firmware bytes are never written to repository, stdout or artifact. Only execution metadata and observed register effects are published.

This must NOT be called complete CRE runtime wiring, a device-driver emulator, radio radar physical behavior, a validated DSP/BBP model, or a full command response. If a helper calling convention or precondition does not match, the experiment fails with concrete traces and only a proven instruction-boundary result can be accepted. Physical radio and flash remain inaccessible.
