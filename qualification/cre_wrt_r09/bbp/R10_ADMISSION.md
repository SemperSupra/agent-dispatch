# CRE WRT R10 — Real firmware MMIO capability boundary

This increment hardens the previously green actual-firmware Unicorn 2.1.4 BBP helper experiment. **The 4 KiB mapped Unicorn MMIO page is a transport implementation detail, not blanket authority to touch arbitrary device registers.**

A target-backed read and write are permitted at the single independently recovered BBP register address `0xA000420C` (index 0x83). The same real firmware instruction handlers are then invoked with:
- Index `0x82` (adjacent, *mapped* 4 KiB MMIO region) for a read and a write: both must be denied before completing successfully, with the admitted register unchanged.
- Index `0x400` (outside the mapped page): an unmapped-memory hook must reject it with no invented default value.

Actual Unicorn hook receipts distinguish reads and writes using `UC_MEM_READ` and `UC_MEM_WRITE`. An accepted result proves **bounded helper-level firmware instruction execution plus a fixture-owned MMIO admission gate**. The fixture is not a native CRE membrane, and it cannot be claimed as complete firmware/radio/PCIe behavior. No RF, flash, calibration or physical hardware access.
