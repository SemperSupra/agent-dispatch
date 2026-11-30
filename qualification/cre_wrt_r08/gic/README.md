# R08 GIC boot-fault hypothesis

The real Rango DTB causes a reproducible early armhf Linux panic on QEMU virt at `gic_init_bases`, because QEMU virt exposes a different GIC physical address/binding from the Armada385 board. This controlled experiment changes **only the FDT interrupt-controller binding**, redirects the original DT phandle to a new root GIC compatible with **QEMU's existing virtual GIC** and repeats the same kernel/driver. Preserve the unmodified boot as a negative control.

A successful run means the first GIC boot fault is avoided in a *modified device tree*; this is **not** emulation of the Armada GIC register file, not a valid device tree for physical hardware, not a real WRT firmware boot, and not proof of subsequent device fidelity. If it fails, preserve the serial traceback and do not artificially zero-map unsupported registers. The follow-on is the next actual boot failure, not extrapolated peripheral semantics.
