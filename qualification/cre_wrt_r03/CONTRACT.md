# CRE virtual-device observatory contract R03

Public qualification scope: generic QEMU x86_64 Linux with E1000 and restricted SLIRP TCP. **Not** a Marvell Armada 385 board, switch, OpenWrt or radio firmware run.

## Reusable sensor boundary
- Identity: target profile; image hashes; QEMU binary/version, arguments; host runner SHA.
- Ethernet: timestamps, L2 frame evidence (bounded PCAP), virtual NIC identity, guest IP, TCP response hash, negative-port rejection.
- Causal envelope (future): source actor, bus transaction ID, monotonic sequence/time, guest CPU, DMA address, interrupt vector, firmware command ID, effect id, provenance and confidence.

## Actuator admission
- In R03 allowed: create/destroy disposable VM, configure restricted user-mode Ethernet, host-loopback forward, inject host-side TCP request, inspect packet trace.
- In R03 denied: host physical NIC attachment, bridging into production network, arbitrary guest outbound, physical devices, RF, persistent flash, guest privilege beyond disposable VM, PCIe/SDIO mutation.
- Future: interface-neutral `ReadRegister`, `WriteRegister`, `InjectInterrupt`, `SubmitDescriptor`, `InjectFrame`, `AdvanceVirtualTime`, `Snapshot`, `Restore` with per-actuator device address/capability ceilings and per-event evidence.

## Qualification gates
1. Generic network: QEMU boots and real guest responds over forwarded localhost TCP; unforwarded TCP negative control; independent serial and frame evidence.
2. Network stack: reproduce with OpenWrt guest and two isolated VM peers; do not transfer x86 results to WRT hardware claim.
3. Marvell Ethernet model: identify exact Armada MAC/MDIO/88E6352 DSA contract, device tree, descriptor and IRQ traces from pinned driver source; fail closed for unknown registers.
4. Firmware: independent PCIe/88W8964 and SDIO/88W8887 command/event bridges with real instruction-level firmware and immutable binary hashes.
5. Cross-vantage proof: request/driver/bus/MMIO/DMA/firmware/response linked with falsifiable causal IDs. Do not call a synthetic stub a firmware-handler execution.

All public CI work uses public-only inputs and derived artifacts. Device-specific evidence and decision authority remain in the private WRT ledger; generic contracts belong in CRE. No HIL, RF, or firmware flash admission.
