# R18 — Fail-closed CESA accelerator sensor contract with real MAF provenance

This research fixture uses **actual pinned Linux v6.12 CESA TDMA register identifiers** and the verified six-file GPL source content-manifest from the preceding real MAF acquisition run `46348190614`.

A tiny Go transport fixture simulates a four-byte TDMA copy. It separates three observation layers:
1. **Host-issued MMIO control:** register writes to source, destination, length, enable.
2. **Device-internal simulated behavior:** DMA copy and completion bit recorded independently of the host-command event.
3. **Guest-memory observer:** reads back the simulated destination and interrupt status.

A separate reducer verifies sequence, source artifact identity, source/destination/count, the guest readback, and correct event provenance. Negative cases reject forged device completion, fabricated guest effects, reordered observations, altered MAF identity, unknown registers, out-of-bound DMA and unadmitted access. Source identity is validated against the actual Foundry content-manifest receipt downloaded from an earlier passing public run, not a hard-coded string alone.

**Crucial evidence ceiling:** A simulator's internal record and observer share one Go process. They are NOT independent QEMU testbench/device-model witnesses or physical Marvell accelerator behavior. This proves only the source-grounded event contract, fail-closed actuation and capability to bind the source artifact via an existing canonical Foundry identity. The existing Jetson R8 real QEMU GPU/host1x + external QTest dual-vantage evidence is the independent runtime donor, **not proof of Armada CESA fidelity**.

To promote CRE WRT CESA to F1, a real QEMU device model or real Linux `marvell-cesa` driver must issue these registers, an independently observed guest memory change/IRQ must corroborate the internal device event, and the exact source/binary and Foundry identity must be recorded. No physical device, RF, flash or public artifact publication is authorized here.

Human-facing command: `GO111MODULE=off go test -race ./qualification/cre_wrt_r18/cesa`; machine-readable evidence: `cesa-vantage.json`. Automation/agents must inspect `claim_ceiling`, `native_cre_runtime_connected` and `actual_cesa_hardware_emulated` before using the result.
