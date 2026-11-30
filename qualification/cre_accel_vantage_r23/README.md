# CRE accelerator-emulation evidence importer (R23)

Consumer of existing CRE/VHE/Observatory and source-runner evidence; **not** a new QEMU adapter, scheduler, control-plane or validation authority. Its output is an offline sensor projection into CRE's evidence system. Keep the active DLE at [CRE VHE #12](https://github.com/mark-e-deyoung/ghidra-tools/issues/12) and Foundry acquisition at its existing [private authority](https://github.com/SemperSupra/model-artifact-foundry-private/issues/39).

## What is real and what is not

The importer checks two **actual public native QEMU/QTest producer runs**, using caller-supplied original ZIPs with fixed exact SHA-256 identifiers:

| Profile | Public run and artifact | Proven replay vantages |
| --- | --- | --- |
| `gpu-dma` | [46335863342](https://github.com/SemperSupra/agent-dispatch/actions/runs/46335863342), artifact `15339823152` | QTest MMIO, synthetic GPFIFO/GMMU command, independent *within-run* guest RAM readback and disabled-BAR1 refusal |
| `gpu-host1x` | [46336069081](https://github.com/SemperSupra/agent-dispatch/actions/runs/46336069081), artifact `15339798615` | QTest MMIO, synthetic GPU method, Host1x syncpoint readback and disabled-BAR1 refusal |

The native producer source lives in `qualification/cre_jfl_r6/`; see [public JFL source-adjacent index](../cre_jfl/README.md). Both producer archives have been independently downloaded and ZIP/SHA/CRC checked, and their full QTest transcripts inspected. The importer **does not** make QEMU produce new native events by itself.

Run on a trusted machine with two existing verified public artifacts:

```sh
cd qualification/cre_accel_vantage_r23
go test -v main.go main_test.go
go run main.go -gpu /private/path/gpu.zip -host1x /private/path/host1x.zip -out /private/new-receipt.json
```

It refuses unknown archive bytes, missing/malformed source identity, mismatched simulator binaries, forged success/physical-parity claims, lost/reordered readback or disabled-gate events, and two known direct CPU-effect forgery patterns. Successful import is an **offline, single-provider, exact-public-QTest-witness** result, not native CRE session attach.

## Transferable sensor contract

Apply this pattern to FRITZ 7590 / 8.25 and later WRT/Jetson hardware models only after matching **exact device-specific source and artifacts**:

1. Host/guest CPU transaction request: driver or QTest MMIO/PCIe/host command, with run and CPU/process incarnation.
2. Emulated interconnect/device handler: MMIO decode, modeled register transition, firmware microcontroller instruction, DMA mapping and interrupt events where actually emitted.
3. External readback: QTest guest RAM values, register/IRQ, Host1x syncpoint, transmitted bytes, Ethernet packet or persistent filesystem effect. An event on a single provider is a distinct **layer**, not an independent trust authority.
4. Boundary controls: disabled gate, rejected MMIO, missing IRQ, invalid descriptor, no data-plane effect; independently check unchanged state.
5. Evidence binding: immutable model binary/source SHA, provenance/Foundry artifact ID, execution context, timestamp/clock domain, event-loss counters, replay/branch/generation, provider identity, and explicit UNKNOWN on absent bridges.

FRITZ priority candidates: QCA segmented firmware/PCI host path, VRX518+ACA/MEI PCIe, PPE/GSWIP/MDIO+DMA, EIP97/123 crypto, NAND/ONFI/MTD, DECT HEX loader, FPGA bitstream load. Those are separate source-identified **future probes**, not qualified accelerator models.

Do not elevate an archived QTest trace to physical-chip parity, authenticated host↔guest causation, successful stock-firmware boot, live CRE control, persistent effects, or mutation authority. This importer deliberately records event-loss and cross-run clock/domain linkage as UNKNOWN. CRE's `cre.products/1` runtime may consume its offline record later, but this tool does not alter that frozen API.

All public CI here uses source-owned synthetic tests and the ordinary free public Ubuntu runner. Native device producer runs remain at their owning source/workflows. No physical device access or proprietary firmware is needed for these tests.
