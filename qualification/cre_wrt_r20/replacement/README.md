# WRT3200 R20 — independently authored ARMv7 firmware-function replacement

**Outcome first:** The target is independent firmware that can eventually replace the WRT3200ACM's closed radio firmware. This experiment establishes the first small deliverable: original ARMv7 code compiled from source, exercised against the exact recovered 88W8964 firmware behavior, and delivered as a standalone ELF plus binary fragment for inspection. It is NOT a complete firmware, a Linksys-compatible downloader container, or a flashable physical-device payload.

Source files: `bbp-replacement.S` (independently authored Apache-2.0 ARMv7 assembly) and `compare.py`. GNU binutils for `cortex-a9` assemble and link candidate code at 0x10000. The original code remains separate at pinned public upstream `kaloz/mwlwifi@db97edf20fadea2617805006f5230665fadc6a8c`, SHA256 `ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751`, size 451040. The original image is NEVER uploaded.

## Falsifiable acceptance

1. Use actual original firmware instructions at 0x7BF0 (BBP read) and 0x7C14 (BBP write) as the behavioral oracle. Input ABI: r0=BBP register index, r1=write value, LR=return. Read/Write at index0x83 maps to MMIO0xA000420C.
2. Execute the independently authored replacement functions under the same Unicorn 2.1.4 ARM CPU, register initial state, MMIO and stack with real instruction and memory-event observations.
3. Require **four positive equivalences** (two read values, two write values): actual memory access operation/address/value, return r0, final MMIO and success return. This is not proof of equivalence for all possible inputs.
4. Require **four negative controls** (read/write at indices 0x82 and 0x84): replacement returns r0=-1 without changing the observed MMIO, issuing a hardware-register event or fetching unmodeled hardware.
5. Preserve generated code SHA, source SHA, symbol entry addresses and byte count. Promote only scoped behavioral equivalence, not full firmware image fidelity, RF or physical hardware compatibility.

## Product roadmap after this gate

**P1 full firmware replacement:** Reconstruct and independently implement the host-command transport/ABI, reset/interrupt/vector sequence, memory ownership, station lifecycle, security/keys and all required firmware services; maintain exact driver-facing compatibility. Own buildable code, tests and versioning; reverse-engineered vendor bytes are only comparison inputs, not shipped firmware.
**P2 whole-router emulation:** Complete Armada boot/peripheral and both radio chip host buses, then use the emulator to validate increasingly complete independently authored firmware images and fault recovery.
**P3 CRE flywheel:** Log which sensor/actuator/vantage was needed to resolve each firmware hypothesis; upstream reusable improvements only after mission impact has been demonstrated.

A linker-produced ELF/BIN is a **function fragment**. Firmware image framing, RAM/IRAM regions, code/data placement, scheduler and boot admission remain unqualified. Even a passing emulator comparison **does not authorize physical flashing, calibration writes or RF transmission**. Physical replacement is a separate controlled experimental qualification with rollback and reference-router preservation.
