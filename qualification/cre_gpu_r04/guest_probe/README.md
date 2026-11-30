# R04 model-only guest GPU ioctl initialization preflight

This is a finite deterministic **synthetic** state-machine to prepare eventual Linux nvgpu full-guest emulation, not an actual host ioctl broker or kernel driver. Operations are named after authentic R32.7.6 UAPI declarations but the emulator is not yet attached to real Linux. No kernel ioctl numeric codes or CUDA driver are called in this workcell. All modeled successful steps are explicitly MODELED_ONLY and every synthetic GPFIFO submission is refused because no authenticated, protected executor is admitted.

The fixture models control open, characteristics query (without asserting real hardware characteristics), channel open, address space allocation, channel bind, bounded 4KiB virtual memory map and FIFO allocation. Tests refuse stale/foreign process incarnation, caller-claimed wrong role, unbounded/unmapped allocation, missing FIFO, unknown command and wrong virtual board profile. Model-only role strings are user-input and are NOT an HLIB credential/CRE authorization; protections are semantic preflight guards only, not host DMA or GPU process isolation.

No host memory is ever modified; no vendor source bytes, firmware, stock images or GPU host device access. Tested output is a machine-readable CRE preflight design receipt, not a feature claim for the real Jetson driver or a live sensor/actuator.

Subsequent real adapter must bind exact AArch64 numeric ioctls, L4T nvgpu kernel state and process incarnation, external CRE authorization, address ownership, guest/host effect readback and independent negative controls. Generic CRE/VHE admission stays with existing owners, not this model.
