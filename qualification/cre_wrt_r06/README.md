# CRE R06 — bounded virtual-device actuator contract

Go stdlib synthetic, concurrent-safe virtual register/IRQ/time device. Admission is explicit and immutable. Every success and denial is observable and sequence-numbered; snapshot/restore affect only in-memory state. Write/IRQ/time default to deny. Never expose a host network bridge, RF, calibration, firmware flash, or physical device.

The target W8964 BBP register `0xA000420C` is used as a **known-address test fixture**; this test does not execute the real W8964 firmware, a guest driver, QEMU or a real Marvell peripheral. A passing synthetic unit test qualifies the effect-denial interface shape and race behavior, not target hardware fidelity or CRE native runtime integration.

Future bridge: reusable contract belongs in the CRE producer, with QEMU/Unicorn adapters supplied as substitutable implementations. A candidate may be promoted to F1 only after target-ISA code issues a real register/bus operation through that adapter and the receipt observes expected CPU/bus/state effects independently. F2 requires corroboration against actual hardware traces.
