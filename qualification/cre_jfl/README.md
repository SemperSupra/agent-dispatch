# CRE Jetson firmware and accelerator qualification entrypoints

This directory is the discoverability index for **public-safe, bounded experiments**, not a separate product registry or acceptance authority. The experiment source code, workflow files, native public GHA results, and their machine-readable `out/verdict.json` or other named output remain the authoritative observed evidence. No workflow here takes private device firmware, user secrets, recovery images, or physical board access.

## Use and inspect

For a **human**: open the linked workflow and its test source, inspect positive and negative results, and distinguish the declared fidelity from actual hardware functionality. The workflow artifacts retain structured JSON and relevant transcripts for seven days; permanent source is in Git. Read results in the GitHub Actions interface or extract the artifact locally.

For **deterministic automation**: invoke only the documented workflow after a source change in its declared paths; read the corresponding versioned JSON output and check `pass`, `fidelity`, `source`/`revision`, binary hashes when present, and observed conditions. A runner conclusion alone is not hardware or firmware qualification. Fail closed on missing/malformed evidence and compare the exact workflow head SHA.

For **reasoning agents**: follow the current repository working instructions and governing work item; inspect published experiment source and native evidence before proposing an actuator. A source inventory is not an executable model. Unknown or unsupported device actions must remain ineligible for real-target mutation. Do not copy confidential targets into these public workcells.

## Capabilities and tests

| Experiment | Source | Public workflow | Proven scope |
| --- | --- | --- | --- |
| Nvidia GPU 3D class method vocabulary | `qualification/cre_jfl_r5/gpu_class_census.go` | `.github/workflows/cre-jfl-r5-gpu-classes.yml` | **F0:** numerical macro inventory, source hashes, missing/duplicate/bitfield negative controls |
| Tegra X1 GPU BAR0, FIFO IRQ and control-register witness | `qualification/cre_jfl_r5/gpu_native_qtest.py` | `.github/workflows/cre-jfl-r5-gpu-qtest.yml` | **F1:** native modeled MMIO reset/read-only/IRQ latch and clear; host1x/TSEC transport |
| Tegra X1 GPU FIFO/GMMU semaphore DMA | `qualification/cre_jfl_r6/gpfifo_semaphore_probe.py` | `.github/workflows/cre-jfl-r6-gpfifo-semaphore.yml` | **F2:** synthetic GPFIFO→GMMU→guest-memory payload 0xBEEFCAFE, BAR1-disabled negative |
| Tegra X1 GPU FIFO/host1x synchronization | `qualification/cre_jfl_r6/gpfifo_host1x_probe.py` | `.github/workflows/cre-jfl-r6-gpfifo-host1x.yml` | **F2:** one synthetic SyncptAction increments modeled syncpoint 0→1; BAR1-disabled negative |
| Selected PTX to CPU code execution | `qualification/cre_jfl_r5/ptx_native_bakeoff.py` | `.github/workflows/cre-jfl-r5-ptx-bakeoff.yml` | **F3 software reference only:** selected PTX AOT native tests, object compilation, invalid-input negative |
| Synthetic Tegra X1 BPMP firmware instructions | `qualification/cre_jfl_r4/bpmp_execution_probe.py` | `.github/workflows/cre-jfl-r4-bpmp-execution.yml` | **F2 embedded processor:** independently authored ARM7 synthetic instructions produce a measured marker |
| Real Tegra X1/ X1+ model build and UART | `qualification/cre_jfl_r3/tegraqemu_probe.py` | `.github/workflows/cre-jfl-r3-tegraqemu.yml` | **F1:** pinned QEMU binary build, native UART QTest, provenance |
| NVDLA public IP source survey | `qualification/cre_jfl_r3/nvdla_audit.py` | `.github/workflows/cre-jfl-r3-nvdla.yml` | **F0:** source, license and build dependency evidence; no NVDLA/Jetson equivalence |
| NVIDIA GPU/Tegra hardware topology | `qualification/cre_jfl_r3/accelerator_census.py` | `.github/workflows/cre-jfl-r3-accelerators.yml` | **F0:** compiled Linux device-tree candidate nodes; no peripheral behavior |
| **TX1/Nano/TX2 real GPL U-Boot source builds** | `qualification/cre_jfl_r7/uboot_build_receipt.py` | `.github/workflows/cre-jfl-r7-open-uboot.yml` | **Source-built firmware:** AArch64 U-Boot ELF and BIN, pinned GPL source, board config, source hashes; **no hardware boot or NVIDIA proprietary reconstruction** |
| **Real Tegra XUSB/VIC/NVDEC/NVENC/NVJPG object provenance** | `qualification/cre_jfl_r7/restricted_firmware_census.py` | `.github/workflows/cre-jfl-r7-firmware-metadata.yml` | **F0 rights-bound metadata only:** 15 upstream binary Git object IDs and GPL driver-source links; restricted NVIDIA firmware bytes **never fetched** |
| **Low-level open firmware source donors** | `qualification/cre_jfl_r7/open_donor_census.py` | `.github/workflows/cre-jfl-r7-source-donors.yml` | **F0 source evidence:** exact Hekate, Atmosphère, NVIDIA EDK2 and U-Boot revision/role/license/file hashes, not proven Jetson implementation |
| **Real GPL U-Boot raw-binary reverse benchmark** | `qualification/cre_jfl_r7/opensource_binary_groundtruth.py` | `.github/workflows/cre-jfl-r7-open-binary-groundtruth.yml` | **F0 open-source firmware analysis:** blind raw AArch64 disassembly and ELF source-labeled function-address ground truth for TX1/Nano/TX2 |

## Accelerator observability as a CRE vantage (R8)

These are actual, bounded observations on **emulated** Tegra devices. QTest read responses (sensors), submitted MMIO/guest-memory writes (controlled actuators), QEMU GPU-internal source instrumentation, and ARM7 TCG instruction-block observations are different layers. None alone proves physical hardware parity, firmware trust-chain release or actual GPU shader execution.

| Accepted experiment | Source and workflow | Proven scope |
| --- | --- | --- |
| Model Artifact Foundry exact artifact acquisition | qualification/cre_jfl_r8/maf_local_adoption.py; .github/workflows/cre-jfl-r8-maf-adoption.yml | Existing MAF content-manifest adoption of previously verified GNU GPL U-Boot Nano and Tegra X1 QEMU. Real canonical identity, no OCI promotion or selection. |
| External QTest observation and independent critic | qualification/cre_jfl_r8/accelerator_vantage_correlator.py; .github/workflows/cre-jfl-r8-vantage.yml | 93 observed events; 47 read sensors and 46 controlled write actuators from two native GPU/GMMU/DMA/host1x experiments; four tampered/omitted-input negatives refused. |
| In-model GPU observation from source patch | qualification/cre_jfl_r8/patches/0001-cre-accelerator-inmodel-vantage.patch and qualification/cre_jfl_r8/inmodel_accelerator_probe.py; .github/workflows/cre-jfl-r8-inmodel-sensor.yml | Real source-patched Tegra QEMU emits CRE_ACCEL_V1 GPU MMIO/command and GMMU DMA log events; independently verified guest memory output and derived MAF artifact identity. |
| Embedded BPMP instruction/firmware visibility | qualification/cre_jfl_r8/bpmp_instruction_vantage.py; .github/workflows/cre-jfl-r8-bpmp-cpu-vantage.yml | Actual ARM7 TCG instruction-block observation paired with external QTest SRAM write; stopped-CPU negative; separate MAF synthetic-firmware identity. |

Evidence semantics: all event order is local to its originating observation source. TCG translation-block logs are not instruction-retirement counts. QEMU source logs and QTest readbacks are different vantages within **one virtual hardware provider**, not independent physical instruments. The source actor does not authenticate the outcome. Actual device/clock correlation requires further evidence.

Source-derived emitter format CRE_ACCEL_V1 has phase, register/method or address and operation-specific fields. Do not treat its test-only format as a generic CRE/CLIP/Observatory API; the owning VHE/CRE adapters must independently qualify mapping and source-event identity. Backends should preserve unknown clock or loss data as UNKNOWN rather than inventing observed rates.

Model Artifact Foundry owns exact input and derived binary identity, not experiments or model hardware fidelity. Base QEMU and sensor-patched QEMU have **different** MAF content-manifest candidate digests. Local adoption is reproducible, hash-verified, not approval or GHCR publication.
## R9: public Nano GNU GPL U-Boot chip-model entry witness

The source-only [R9 native probe](../cre_jfl_r9/uboot_execution_probe.py) and [public workflow](../../.github/workflows/cre-jfl-r9-nano-uboot-execution.yml) reuse **existing exact-source, content-hash-verified** Jetson Nano U-Boot ELF/BIN and pinned Tegra X1 QEMU. The probe derives actual AArch64 ELF load and entry coordinates; it checks guest RAM via QTest independently of a CPU-stop vs CPU-running TCG translation-block observation. Read the workflow artifact `out/verdict.json` and bounded CPU/serial evidence, including first failures; acceptance requires a valid stopped-CPU negative.

**Proven scope:** `ENTRY_TRANSLATED_BOOT_NOT_PROVEN` — actual public GHA native execution observed ELF entry translation and matching guest memory under the software-model CPU. **No U-Boot serial banner was observed.** Bootloader initialization, correct Nano board peripherals, NVIDIA original ROM/MB1 firmware, signing/loadability and a physical Jetson are **not** qualified. This is not NVIDIA proprietary firmware reverse engineering or physical device actuation. Existing Foundry content-manifest candidates remain unapproved and not published; the R9 fixture does not create a new registry.

## R10: licensed Nano U-Boot early-start handoff and UART breakthrough

The [original synthetic AArch64 CPU-control differential](../cre_jfl_r10/boot_stall_differential.py) runs in the [public control workflow](../../.github/workflows/cre-jfl-r10-boot-stall.yml). A six-instruction synthetic guest writes a verified 32-bit DRAM marker when running, not with the CPU stopped. The same exact GPL Nano U-Boot ELF/BIN image begins translating at `0x80080000` without producing a serial banner; after native running the sampled CPU PC is in the low exception-vector region. The control proves functional emulated CPU/store/DRAM/loader, not normal U-Boot initialization or hardware identity.

The [independent GPL U-Boot handoff experiment](../cre_jfl_r10/boot_handoff_probe.py) runs in the [public handoff workflow](../../.github/workflows/cre-jfl-r10-handoff.yml). Its source-backed register value **`UBOOT_NOT_LOADED_FROM_SPL = 0x13578642`** is from pinned upstream `u-boot/u-boot@5508406582f6f7120dce0c4b3059819a41788db2`, `include/spl.h` Git blob `5078d7525abbd57c62c8d6368f763e14f19c1c7f`. An independently authored 12-byte AArch64 shim at `0x80200000`, outside the GPL image's occupied extent, sets register X0 then branches into the **unchanged** real Nano U-Boot image. The stopped-CPU, no-sentinel native baseline, and running handoff are separately observed in one actual QEMU model provider.

**Observed difference (R10):** original no-sentinel case enters `0x8008370c` and emits **zero** UART bytes; synthetic handoff takes `0x8008371c`, proceeds through early U-Boot initialization, and emits **165 UART bytes including a real U-Boot banner** from the unchanged source-built GNU GPL firmware. Machine artifact `out/handoff-verdict.json` holds actual QTest/CPU/trace readback and branch/banners as individually checked assertions. This is a materially useful boot-state/handoff discovery; it is **not** complete boot, a successful command prompt, an authenticated NVIDIA ROM/MB1 chain, physical Nano loadability, power/thermal parity, or execution of original restricted NVIDIA firmware. The original bare U-Boot bytes, qualified MAF identities and vendor-rights boundaries are unchanged.

The scripts/workflows and structured native artifacts are the only source of current experimental truth; private CRE JFL #26 remains owning DLE, CRE VHE #12 owns a general importer, and the existing Foundry owns artifact promotion and rights. No new registry, scheduler or privileged runner is introduced.

## R11: QEMU memory configuration versus unchanged GPL U-Boot DRAM reporting

The read-only [R11 native UART and QMP census](../cre_jfl_r11/post_banner_census.py) runs in two independent standard public GitHub-hosted [matrix jobs](../../.github/workflows/cre-jfl-r11-post-banner.yml), one with `-m 512`, the other `-m 1024`. Both use **the same exact published and verified GNU GPL Nano U-Boot and GPL Tegra QEMU binary bytes**, with the source-defined R10 X0 handoff shim. Neither job injects guest console commands or modifies hardware. Native QMP `query-memory-size-summary`, QTest firmware-image readback, QMP sampled CPU PC and the serial file are independent observation layers *within the same virtual machine provider*, not physical sensors.

Actual native result: QMP reports 536,870,912 versus 1,073,741,824 bytes corresponding to the requested RAM sizes, while the original GPL Nano U-Boot reports **`DRAM: 8 GiB (total 7.5 GiB)` in both cases**. The UART has **165 bytes** in both cases at 0.3, 1, 3, and 6 seconds; no `Tegra210 (P3450-0000) #` interactive U-Boot prompt was observed within six seconds. This demonstrates a source/model/firmware DRAM-report discrepancy. It does **not** establish RAM aliases, real silicon capacity, a completed boot, guest-clock timing, a hardware fault or the precise line of code responsible for the 8 GiB report.

The [independent existing-workflow comparator](../cre_jfl_r11/compare_memory.py) admits only the two actual native source-pinned machine `verdict.json` receipts and requires QMP base-memory, real U-Boot banner, original source revisions and explicit non-physical fidelity; it rejects changed QEMU source identity and missing QMP records. The output is `comparison.json`; all three native/critic receipts are retained by the workflow. An earlier 2 GiB public-runner candidate failed with a broken QTest pipe after QMP had returned 2 GiB, with **no accepted post-banner result or established underlying exit cause**. It is preserved as a failed bounded iteration, not silently called 2 GiB-compatible or physical hardware evidence.

Next frontier is the exact source-backed DRAM reporter/board-memory mapping and the earliest boot-stage where UART output stops, with targeted additional virtual peripherals only after a missing behavior is actually isolated. Existing Foundry identities remain unapproved local candidates; CRE VHE retains the sole generic importer. No new scheduler, artifact registry or publication gate is created.

## R12: approved liberation MVP — source readiness, CRE VHE critics, and safe HIL

This section is a **single code-adjacent index** for the latest public-safe
qualifications; the actual source, native runner jobs and structured receipts
remain authoritative. The owner-approved MVP prioritizes real Jetson control,
then accelerator virtual hardware, then CRE improvements. Source compilation,
emulator results and local synthetic HIL fixtures do **not** qualify any real
Jetson image as loadable, reversible or production-ready.

| Capability | Source / actual public workflow | Observed scope and limits |
| --- | --- | --- |
| **Five-board liberation source/rights readiness** | `qualification/cre_jfl_r12/readiness.py`; `.github/workflows/cre-jfl-r12-readiness.yml` | Actual pinned R7 GPL TX1/Nano/TX2 ELF/BIN/notice, EDK2 donor, 15 NVIDIA firmware objects **metadata only**; five profiles and 55 component claims, 5 actual negative controls. Physical identity, loadability and safe rollback UNKNOWN. |
| **GPU/Host1x causal critic hardening** | `qualification/cre_jfl_r8/accelerator_vantage_reduce.py`, `qualification/cre_jfl_r12/causal_holdout.py`; existing `.github/workflows/cre-jfl-r8-accelerator-vantages.yml` | Two independent actual native GPU models, 52 DMA+41 Host1x QTest events; 16 forged/omitted/extra control negatives rejected; exact model/MAF verified. **Source-specific**, not generic VHE importer or physical GPU claim. |
| **Evidence/CRE flywheel checkpoint** | `qualification/cre_jfl_r12/flywheel_evidence.py`; `.github/workflows/cre-jfl-r12-flywheel.yml` | Actual R9–R11 no-banner→documented X0 handoff→UART correction and QMP-versus-firmware DRAM contradiction independently replayed; 9 evidence mutations refused. Cross-target and generic CRE/runtime improvement **NOT_RUN/NOT_ADMITTED**. |
| **Fail-closed read-only owner HIL collector** | `qualification/cre_jfl_r12/readonly_hil.py`, `qualification/cre_jfl_r12/README-hil.md`; `.github/workflows/cre-jfl-r12-hil-readonly.yml` | Local-only private 0600 JSON, overwrite/absent/wrong hardware rejection, collects no serial/MAC/keys/fuses. Public CI is **SYNTHETIC_FIXTURE_ONLY**, no real Jetson was touched. |
| **Original source-controlled arm64 PID1 and initramfs; Foundry local candidate** | `qualification/cre_jfl_r12/minirootfs/main.go`, `qualification/cre_jfl_r12/minirootfs/package.py`; `.github/workflows/cre-jfl-r12-minirootfs.yml`; existing `qualification/cre_jfl_r8/maf_local_adoption.py` and `.github/workflows/cre-jfl-r12-maf-rootfs.yml` | Actual source-built Go 1.24.4 Linux/arm64 PID1 QEMU **user-mode** selftest and deterministic 748,218-byte newc initramfs; raw SHA256 `1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6`. Existing Foundry local repeated adoption content-manifest `sha256:161fd7fcbce03f26d8de461e414bf9e548ac7db639f927b90eb5718212238d76`. **Unapproved candidate only**; subsequent combined software boot was qualified on generic ARM virt, not a Tegra210 motherboard, OCI, actual Jetson or rollback. |
| **Source-built Nano Linux Image + DTB** | `qualification/cre_jfl_r12/nano_linux_build_receipt.py`; `.github/workflows/cre-jfl-r12-nano-linux.yml` | Actual GPL Linux v6.12 pinned cross-build **public GHA #46358419375 PASS**, custom `CONFIG_LOCALVERSION=-jfl-mvp-r12`; `Image` 38,246,912B SHA256 `d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5`, Nano DTB 84,229B SHA256 `794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0`; source/architecture/board negative controls PASS. **Not physically booted on Nano; loadability/rollback UNKNOWN.** |
| **Native generic ARM software ABI integration** | `qualification/cre_jfl_r12/arm64_composition_probe.py`; `.github/workflows/cre-jfl-r12-arm64-composition.yml` | Actual public **GHA #46361002475 PASS**: exact compiled 6.12.0-jfl-mvp-r12 kernel boots under QEMU **generic ARM virt**, original AArch64 Go PID1 starts and emits typed JSON; without-initramfs negative does not. Nano DTB identity verified but **not applied to generic virt**; no Tegra, GPU, physical boot, secure-boot or recovery claim. |
| **Pinned GPL DRAM source discrepancy** | `qualification/cre_jfl_r12/dram_source_audit.py`; `.github/workflows/cre-jfl-r12-dram-source.yml` | Actual public **GHA #46360507039 PASS**: exact GNU GPL U-Boot, Tegra QEMU and upstream Linux v6.12 source; Nano source-DTS default memory node 4GiB versus previously observed R11 QMP 512/1024MiB and U-Boot 8GiB report. Source F0 candidates only; virtual controller cause and actual physical memory UNKNOWN. |

### Original minimal source-controlled rootfs entrypoint

The MVP rootfs prototype is not another full distribution. A standard
Go 1.24.4 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` build of
`qualification/cre_jfl_r12/minirootfs/main.go` produces an AArch64 static
`/init` that emits bounded structured diagnostics when launched as guest
PID1. The public CI exercises only a distinct `JFL_SELFTEST=1` mode using
`qemu-aarch64`; that does NOT launch guest PID1 or test mounts/boot.
The deterministic newc `initramfs.cpio.gz` is generated by the adjacent
`package.py` from source-pinned ELF bytes and its actual runner receipt.

The existing Model Artifact Foundry adopter supports `--kind nano-rootfs`
against actual qualified public run #46359517488, producing the distinct
unapproved local content-manifest identity above. Neither verified source
nor Foundry admission establishes a Nano secure-boot-compatible image, a
physically booted Jetson, OCI production selection or rollback. Keep raw
source/binary SHA, Foundry content manifest and OCI identity distinct.

### R12 native software-composition acceptance ceiling

Actual source-built kernel and original PID1 can run together, with observed
serial output and structured evidence, under ordinary QEMU ARM virt. The
current public workflow intentionally does NOT supply the Jetson Nano DTB
to a generic virt machine because doing so would conflate hardware buses
and virtual peripherals. Source-built Nano kernel and DTB provenance are
independently qualified, but the physical B01/A02 carrier, boot ROM/MB1,
stock recovery/rollback and actual board device drivers remain untested.
An ordinary QEMU virt boot must not advance physical Jetson release status.
### Next physical admission step

An admitted local actor, not a public GHA runner, must independently read the
real board/carrier revision and stock boot-trust/storage/recovery state.
`readonly_hil.py --help` describes the local-only read path; the companion
README gives human, automation and agent entrypoints. Do not send private
real-board logs, vendor firmware, keys or personal device identifiers to public
GitHub Actions or claim real-device testing from a synthetic cloud fixture.
Even a successful private inventory is **not** authorization to write a fuse,
boot partition or firmware. The first MVP physical acceptance is actual
owner-modified kernel/DTB/rootfs boot with independently verified backups,
three cold boots and a successful reversible change/rollback.

### Evidence boundaries for all consumers

The single source of capability truth is the current checked-in source plus
its exact public native receipt. Device-internal QEMU logs and QTest are
different observations from one virtual provider, not independent silicon.
Source-compiled U-Boot and a real model UART banner are useful boot-contract
evidence, but not physical NVIDIA ROM/MB1 signature-chain compatibility.
An unknown or unqualified actuator must remain unavailable. Rate/loss,
clock-domain reconciliation, shader execution, silicon behavior and full CRE
native runtime admission remain separately gated.

## R13–R14: actual GNU GPL ARM64 Linux + original PID1 execution and source component evaluation

R12 produced an **actual** source-controlled GNU GPL Linux v6.12 Nano-target
arm64 `Image` (38,246,912B, raw SHA256
`d4aa33597718fdd36a4d880ccedbebcf5607d6924d512a810ef9ba3315625ec5`)
and `tegra210-p3450-0000.dtb` (84,229B, raw SHA256
`794ae01e050356edabd6e9748758a9c2c25bddb22f640da3d61bb2964587dca0`),
plus original static AArch64 Go PID1 initramfs (748,218B, raw SHA256
`1bc1bb503972d63b0c90399b35e878e443ba07a14f788ea6886b3fcc2070bdb6`).
All are source-built/pinned real public artifacts; no raw NVIDIA firmware was
acquired, and no owner device or BSP boot path has been tested.

**Native full-system software integration [R13 source](../cre_jfl_r13/systemboot.py),
[public workflow](../../.github/workflows/cre-jfl-r13-systemboot.yml):**
public free GHA #46361000880 PASS. Actual Linux kernel and Go PID1 started on
**generic QEMU ARM `virt` / Cortex-A57 / TCG / PL011 UART**, not on a Tegra210
motherboard. The positive arm printed both Linux-version and
`JFL source-controlled PID1 jfl-mvp-r12 (arm64) online` plus typed guest JSON.
The negative arm kept Linux booting but specified a nonexistent `rdinit`;
no original PID1 marker appeared and a guest panic was observed. The first
failed attempt and its ROM lookup error remained intact; corrected by disabling
default QEMU ROM-requiring devices without relaxing acceptance. Artifact is
`cre-jfl-r13-arm64-linux-pid1-virt-native` (GHA #46361000880, artifact
#15350114101). **The separately compiled Nano DTB was not injected into
the generic QEMU `virt` board**, which generates its own device tree.

**Existing Model Artifact Foundry [R13 source](../cre_jfl_r8/maf_local_adoption.py),
[workflow](../../.github/workflows/cre-jfl-r13-maf-kernel.yml):**
public GHA #46361295674 PASS, two distinct **UNAPPROVED/UNSELECTED**
content-manifest candidates, no OCI release. Kernel:
`sha256:04f8a2abee6da7b8e3a55263bdcf7171a47aeef196b17e3918469bf21925311e`.
Nano DTB:
`sha256:71aec1a66172855ef60d85240a6fc2f3e80289ea45abbee81717ec60b4a90610`.
Original Go initramfs existing MAF content-manifest remains
`sha256:161fd7fcbce03f26d8de461e414bf9e548ac7db639f927b90eb5718212238d76`.
These are distinct content-manifest digests, not raw SHA256 or OCI digests.
Foundry owns custody and rights; this directory does not own selectors.

**Source evaluation staging [R14 source](../cre_jfl_r14/stage_components.py),
[workflow](../../.github/workflows/cre-jfl-r14-stage-components.yml):**
public GHA #46361597447 PASS, six forged/altered/missing input negatives
rejected, repeated deterministic archive construction and independent archive
member readback PASS. The archived bundle is called
`jetson-nano-SOURCE-EVAL-NOT-FLASHABLE.tar.gz` (14,703,417B raw SHA256
`49983f2c1942b5f812f5a133b220f1f711616eb76f39ecb3352a7141c36c7b38`).
Its public CI artifact is `cre-jfl-r14-nano-nonflashable-source-eval` (GHA
#46361597447, artifact #15350861352). It contains actual source-built
kernel, Nano DTB and initramfs, original GPL notice/source DTS, versioned
machine manifest and prominent non-flashable disclaimer. **No board-specific
NVIDIA bootloader packaging, flash commands, secure-boot loadability, GPU
firmware, board identity, physical backup or rollback** is included or proven.

The first physical acceptance still requires an independently connected
authorized *owned* Nano with verified board and carrier revision, current
boot trust, read-only inventory, stock backup and supported recovery. The
existing [local-only read-only HIL source](../cre_jfl_r12/readonly_hil.py)
and [operator instructions](../cre_jfl_r12/README-hil.md) provide a minimal
private-data-safe first observation; passing its synthetic free-tier CI is
**not** evidence of a real owner Jetson. Do not flash a staged source bundle,
promote artifact selectors, or advertise real hardware boot from this index.

## R15–R18: local HIL bootstrapping, authentication and one-command owner SD factory

The owner-first Nano HIL approach is **microSD enrollment first, manual
U-Boot PXE second**. The cloud assistant cannot view the owner's LAN or
change NVIDIA BootROM/QSPI/SD hardware. The original source and actual
public runner evidence are the authority; none constitutes real Nano HIL.

| Capability | Source and public workflow | Native qualified scope / mandatory limits |
| --- | --- | --- |
| **R15 stock Nano microSD enrollment / HMAC presence** | [stock rootfs overlay](../cre_jfl_r15/provision_stock_root.py), [Go signed beacon](../cre_jfl_r15/hilbeacon/main.go), [operator guide](../cre_jfl_r15/README.md), `.github/workflows/cre-jfl-r15-hil-bootstrap.yml` | Public GHA #46364309529 PASS both real Go 127.0.0.1 signed UDP beacon and synthetic stock-L4T directory overlay. Creates existing-user SSH **public-key** authorization and unique private per-device HMAC. **Does not** include official vendor SD image or enable sshd/remote control. |
| **R15 A02/B01 manual PXELINUX candidates** | [source staging](../cre_jfl_r15/make_pxe_stage.py), same R15 workflow | Actual existing compiled GPL Nano kernel/DTB/original arm64 PID1 source digests verified and TFTP **candidate** files retained. NO `pxelinux.cfg/default`, DHCP/TFTP service, bootloader activation or proven physical carrier DTB. Requires existing U-Boot PXE-enabled boot chain; not ROM network boot. |
| **R16 local exact SSH host identity and read-only sensor** | [pin + probe](../cre_jfl_r16/pinned_ssh.py), [guide](../cre_jfl_r16/README.md), `.github/workflows/cre-jfl-r16-pinned-hil-ssh.yml` | Public GHA #46364770686 PASS real ephemeral Ed25519 known_hosts pin and OpenSSH strict options, **mock SSH network**. Only nonroot key-based fixed read-only inventory; no remote hardware mutation. |
| **R17 owner-local one-command stock SD image factory** | [local factory](../cre_jfl_r17/stock_sd_factory.py), [guide](../cre_jfl_r17/README.md), `.github/workflows/cre-jfl-r17-stock-sd-factory.yml` | Public GHA #46365171150 PASS synthetic 64MiB owner stock image and **mock libguestfs guestmount**, with actual R15/R16 source logic and private pairing. Requires owner-supplied official Nano stock raw SD image with already configured normal OS user; produces NEW private image. Actual vendor layout, real guestmount, SD boot/recovery NOT_TESTED. |
| **R18 one bounded plug-in discovery → read-only handoff** | [local watcher](../cre_jfl_r18/watch_once.py), [guide](../cre_jfl_r18/README.md), `.github/workflows/cre-jfl-r18-watch-once.yml` | Public GHA #46365730697 PASS **real Go signed UDP localhost** positive, foreign-HMAC refusal, opt-in signed presence and mocked pinned nonroot SSH; no real Jetson or live SSH. One explicit owner-local invocation, no new scheduler or unattended cloud takeover. |
| **R18 unified public HIL bootstrap toolkit** | [reproducible kit](../cre_jfl_r18/unified_kit.py), `.github/workflows/cre-jfl-r18-unified-kit.yml` | Consolidates existing R15 public compiled ARM64 beacon and AMD64 listener plus R12/R15/R16/R17/R18 public sources/docs into one SOURCE/TOOL archive, excluding NVIDIA stock image, private keys and hardware access. **Qualification pending until its exact native CI receipt passes.** |

**Critical physical acceptance sequence** after obtaining and preserving the
matching stock official Nano A02/B01 SD image *locally*: source image/OS user
preflight -> new private SD image copy + R15 per-card enrollment -> unique
R16 SSH host-key pin -> spare card serial-observed physical stock boot ->
R18 owner-local controller signed-beacon receipt -> opt-in nonroot pinned SSH
read-only inventory -> independent board/carrier/QSPI/boot trust, backup and
recovery. Only after those gates can owner-modified kernel/DTB or firmware
placement be evaluated for a specific board. Actual A02/B01 physical
boots, signed boot/fuse facts and recovery/rollback remain **UNQUALIFIED**.

A one-way authenticated UDP beacon does NOT identify physical silicon.
A pinned SSH host key identifies an enrolled OS key, not a verified BootROM
or carrier. No source in R15–R18 implements a general remote shell, reboot,
flash/fuse actuator, router DHCP change or standalone cloud controller.
The existing CRE/VHE/Agent Dispatch authority owns any later local
automation runtime; this directory is one discoverable index, not a
parallel command plane.

## R19: real SD filesystem provisioning + independent model boot sensors

**Status:** Actual public-safe original source experiments complete; **real
Jetson Nano SD image and Nano physical boot remain UNQUALIFIED**. Do not
confuse a synthetic stock-shaped ext4 fixture, QEMU generic ARM `virt`
machine, and an official NVIDIA stock Jetson Nano SD image.

### Actual original 256MiB MBR/ext4 image — native host R15/R16/R17

Existing source `qualification/cre_jfl_r17/stock_sd_factory.py` now
supports **explicit `--mount-backend kernel-loop`**, strictly limited to
a **single 512B-sector DOS/MBR Linux ext4 APP test partition** and
local root permission. It uses the Linux kernel loopback backend,
**not** libguestfs or a raw `/dev/sdX` physical target.
The default `guestmount` libguestfs factory path remains unchanged.
This backend does **not** silently claim to support NVIDIA's full
multi-partition stock SD image layout.

The actual native R19 public qualification in
`qualification/cre_jfl_r19/test_real_image_factory.py`,
workflow `.github/workflows/cre-jfl-r19-real-sd.yml` and
[runner #46368045275](https://github.com/SemperSupra/agent-dispatch/actions/runs/46368045275)
passed. A real original synthetic MBR table and ext4 filesystem were
created in a raw image, the real R17 copying/factory path called R15
stock-rootfs read-only HIL installation and R16 unique ED25519 host-key
pinning, then the resulting raw image was **independently remounted
read-only through actual Linux kernel loopback**. Original extlinux,
kernel and input disk digest remained unchanged. Actual mounted ext4
contained the compiled ARM64 beacon, read-only collector, service
units/timer, public SSH authorization, private HMAC enrollment and
unique local SSH host key. New private output image differed from stock;
missing owner acknowledgment and reapply were refused. This is **actual
kernel/filesystem mutation on SYNTHETIC vendor-free media**, NOT
NVIDIA QSPI/secure boot/first-boot or real-device qualification.

**Failed first approach preserved:** public runner
[#46367486142](https://github.com/SemperSupra/agent-dispatch/actions/runs/46367486142)
could not launch libguestfs `supermin` under Ubuntu 26.04; earlier
R17 only had a mocked guestmount. R19 introduced the explicit
single-partition native kernel-loopback alternative, used real
file-backed ext4 mount and independently verified effects. The first
kernel-loop trial rejected a missing source partition-bound constant;
the corrected exact native run passed. Neither failure is called a
successful libguestfs test.

### Actual source-built GPL Linux guest reading an attached synthetic SD

`qualification/cre_jfl_r19/sd_witness.go` is an original static ARM64
guest PID 1 (no network or flash); `sd_cre_witness.py` creates an
actual original synthetic MBR/ext4 SD disk, independently verifies
host ext4 marker via `debugfs`, and boots the **previously qualified
real GNU GPL Linux v6.12 Nano-target compiled `Image`** on
QEMU generic ARM `virt`, with the synthetic disk presented read-only
as a virtio block device, NOT Tegra SDMMC.

[Public native #46367730482](https://github.com/SemperSupra/agent-dispatch/actions/runs/46367730482)
PASS **7/7 acceptance checks**: real Linux kernel starts in three
independent QEMU arms, guest mounts `/dev/vda1` as ext4 read-only and
reports the source marker, independent host debugfs agrees, absent
virtual block-device fault causes missing-device guest observation,
changed marker causes mismatch, no real-device/firmware claim.
Evidence includes three bounded native UART logs and typed JSON. This
is a **source-specific CRE-style independent sensor/virtual actuator
experiment**, **not** an attached generic CRE VHE importer, Observatory
runtime, Jetson motherboard, GPU or physical SD boot. Internal virtual
block-device fault/positive and host/guest file witnesses are not
independent silicon instruments; clock/loss semantics remain UNKNOWN.

### First-time OEM user setup remains a separate official-image gate

NVIDIA documents `l4t_create_default_user.sh` as a *vendor tool*
for creating a stock default user before a supported flash, potentially
avoiding interactive first-boot `oem-config`. The owner must acquire
the exact matching NVIDIA L4T package and official Nano image **locally**,
review/accept the NVIDIA software EULA personally, and verify the
script's actual compatibility with this board's stock rootfs/image.
See [NVIDIA's archived R32 flashing guide](https://docs.nvidia.com/jetson/archives/l4t-archived/l4t-3275/Tegra%20Linux%20Driver%20Package%20Development%20Guide/flashing.html).
No such script was executed on official vendor bytes in public CI;
R17's current verified local factory still requires an **existing
stock user**. Do NOT bypass that guard by inventing a username/password
or silently accepting an EULA. The owner may run the official supported
vendor preconfiguration path *locally* as a separate explicit step when
verified.

### Ready-to-flash versus source-ready: strict decision

The current source-controlled unified local-HIL kit is **READY FOR
OWNER-LOCAL EVALUATION**, not **READY AS A QUALIFIED PHYSICAL NANO
SD IMAGE**. Reaching the latter requires (1) the actual owner-obtained
NVIDIA Nano SD image/release and boot partition table verified, (2)
preconfigured normal stock user and SSH service, (3) real owner-local
image filesystem modification and independent readback, (4) per-card
HMAC/private SSH pairing, (5) **physically booting one specific
A02/B01 Nano using a spare card**, serial output and hardware identity,
(6) owner-local signed presence + pinned nonroot SSH inventory,
(7) stock backup/recovery and rollback demonstration, and (8) actual
CRE runtime consumer admission where required. Public QEMU generic virt
is a *component* smoke test, not a substitute for NVIDIA T210/QSPI
boot-chain, carrier, SDMMC or physical HIL.

## R20–R21: protected Nano GPT APP, actual direct disk-root boot, and local UART

The owner-priority outcome is a physically bootable, source-controlled,
recoverable Nano. **Only source/runtime fixtures are qualified so far, not
an official NVIDIA Nano SD card or real device.**

**R20 Nano GPT:** [local factory](../cre_jfl_r17/stock_sd_factory.py)
now admits a deliberate owner-local `--mount-backend kernel-loop-nano-gpt`
alongside default libguestfs and the older single-MBR test backend. It
requires a *regular local image file* with source-known first GPT partition
named APP, actual ext4 magic, and at least two source-known separate Nano
boot-stage labels. New
[read-only GPT geometry/bounds source](../cre_jfl_r20/nano_gpt_app.py)
tracks every byte outside APP, including primary/backup GPT and
non-APP firmware/boot partitions, and requires their raw SHA256 to remain
identical before/after provisioning. Native public
[GHA #46434652999](https://github.com/SemperSupra/agent-dispatch/actions/runs/46434652999)
PASS on real **original synthetic four-partition GPT/ext4** with actual
kernel-loop RW+independent RO and 7/7 controls. **No official NVIDIA
stock GPT image, boot-stage binary, QSPI or real Nano was used.**

**R20 actual direct-disk Linux boot:** original static Go AArch64 PID1
is stored on a real source-created ext4 root disk (not in an initramfs).
The previously compiled exact GPL Nano-target ARM64 Linux v6.12 Image
boots on **generic ARM QEMU virt/virtio-blk** using
`root=/dev/vda1 rootfstype=ext4 init=/sbin/init`, **without an initrd**.
Native [GHA #46435702809](https://github.com/SemperSupra/agent-dispatch/actions/runs/46435702809)
PASS all 8/8 independent host debugfs/guest PID1/UART and absent
disk/corrupt-marker negative checks. [Source](../cre_jfl_r20/disk_root_qualify.py).
This is **not** Tegra SDMMC, BootROM, MB1, QSPI, a physical Nano
or a CRE live VHE importer.

**R20 local UART host sensor:** [source](../cre_jfl_r20/local_uart.py),
[operator/automation/agent guide](../cre_jfl_r20/README-UART.md).
Read-only, bounded host UART capture through an explicitly selected
owner-local `/dev/serial/by-id/` connector; raw+typed evidence stored
locally mode 0600, byte hash and monotonic host clock, content classified
**UNTRUSTED**. No UART writes/baud change, flash, boot env or chip
authenticity claim. Native [GHA #46435535189](https://github.com/SemperSupra/agent-dispatch/actions/runs/46435535189)
PASS real Linux PTY synthetic boot/spoof/wrong-source/size/overwrite
negative tests. Real USB-UART hardware HIL still **NOT_CONNECTED**.

**R21 planned integration (pending its own terminal CI):** one QEMU
generic-ARM disk-root boot from a full original synthetic Nano-shaped
GPT with APP #1 and TBC/LNX/DTB fake source boot-stage regions. The
independent host critic will intentionally reject a tampered boot-stage
even when the **generic QEMU virt** guest still boots, exposing the
virtual motherboard's limited early-boot fidelity rather than falsely
certifying NVIDIA hardware. Source:
[GPT guest/host probe](../cre_jfl_r21/gpt_systemboot.py),
workflow `.github/workflows/cre-jfl-r21-gpt-boot.yml`.

**R21 refreshed public local HIL bootstrap (pending native CI):**
[kit build source](../cre_jfl_r21/unified_kit.py),
workflow `.github/workflows/cre-jfl-r21-kit.yml`. Maintains the
existing public R15/R16/R17/R18 tools and exact binary roots, now adding
the required GPT APP source module and read-only physical UART sensor
to avoid an older unified kit missing its new dependencies. The archive
will explicitly **exclude NVIDIA stock SD media, per-device HMAC and SSH
secrets, actual physical UART logs, boot-chain replacements or an
automatically flashable image**.

**Physical release gates remain OPEN:** exact owner Nano B01/A02
and stock QSPI/SD version, *owner-acquired official image and license*,
normal stock OS user, real locally inspected ext4 APP and protected
boot-stage digests, independently prepared spare card, serial-observed
physical boot, HMAC-signed presence + host-key-pinned nonroot SSH
inventory, recovery and reversible modification. A real SD imaging
tool and owner-accessible local actor are required. No number of
synthetic QEMU runs can substitute for actual physical boot/recovery.

## Reproduce and operate

Each experiment is invoked by its own GitHub Actions pull-request workflow. Follow the checked-in workflow's exact tools, pinned donor revision and artifacts. Some runs download an **already public and hash-verified, compiled QEMU binary** from a fixed public workflow run: do not silently substitute a local or different binary. Native binaries and their dependency versions matter; generic `qemu-system-aarch64 -M virt` is not a Tegra motherboard.

The Go class catalog can also be reproduced with `go run qualification/cre_jfl_r5/gpu_class_census.go -root <public-open-gpu-doc-classes-3d-directory> -out out`, after checking the pinned NVIDIA source revision described in its workflow. Expected output: `gpu-class-source.json`, `gpu-class-source.md`.

Hardware/software status is not monotonic across domains. **F0/F1/F2/F3 labels in these experiments describe their specific evidence contract only**: an F3 PTX CPU result is not stronger hardware fidelity than an F2 QEMU GPU command result. Exact unsupported commands, missing DMA/IRQ/clock behavior, GPU shader ISA, full rendering and original NVIDIA firmware execution are **not qualified** by these sources.

## Firmware licensing and source reconstruction

**Do not confuse conditional binary redistribution with permission to reverse-engineer.** NVIDIA's current upstream linux-firmware license file is `LICENSES/LICENCE.nvidia` (older revisions put the same-named license at repository root); its stated reverse-engineering and firmware-translation limitations prevent treating those blobs as unrestricted CRE inputs. The metadata workcell downloads only `WHENCE`, license text, public Git tree object IDs and GPL Linux driver source, **not any vendor firmware binary bytes**. Separate legal authorization or applicable exceptions are prerequisites to any restricted-binary acquisition/disassembly route. A Git blob object ID proves upstream file identity but is not a SHA-256 of downloaded bytes.

Open U-Boot firmware binaries are different: we cross-compiled the exact GPL source for TX1/Nano/TX2 and kept the full GPL license, ELF, raw BIN, configs and source revisions together. This gives the reverser a lawful known-source baseline: parse the raw binary blindly, then score against the ELF function ground truth without pretending to have recovered the exact NVIDIA proprietary boot chain. Source-built U-Boot is not known to load on an NVIDIA-authenticated boot stage without subsequent boot-chain qualification.

## Safety and error boundaries

All experiments use public, redistributable donor source and independently authored synthetic test inputs. They neither exercise physical Jetson recovery/flash nor alter security fuses; no private images or platform keys may be uploaded to public CI. Native software backends are execution references, not replacements for NVIDIA proprietary GPU firmware. Preserve failed runs with source/trace/version and correct the test/model; never relabel a failure as a success.

Do not introduce a separate scheduler, provider catalog, identity broker, long-running agent or incompatible user interface for these capabilities. Reuse CRE's observability/VHE/evidence contracts when integrating into the full runtime. Human-readable summaries derive from the same experiment evidence as automation and agent consumption.
