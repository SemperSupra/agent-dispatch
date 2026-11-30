# Tegra QEMU PCAS baseline

`pcas_baseline.py` runs two fresh QTest processes against the exact Tegra QEMU binary used by JFL R22. It follows the R6 GPFIFO semaphore fixture's channel, GMMU, BAR1 and readback sequence. The pushbuffers differ only in the method word for plain PCAS B (`0x0ae`) versus signaling PCAS B (`0x0af`). Each also carries the existing semaphore release as a positive control. [JFL R22](https://github.com/mark-e-deyoung/ghidra-tools/issues/26#issuecomment-7281365520) · [R6 seed fixture](https://github.com/SemperSupra/agent-dispatch/blob/9d53210b3cc8bef4f4f107f919b3a07b5e7bf9de/qualification/cre_jfl_r6/gpfifo_semaphore_probe.py)

Run the script on Linux with Python 3 and an executable copy of `tegra-qemu-system-aarch64` from the existing public artifact. It checks the binary SHA-256 before launching and requires a new output directory. The published binary needs glibc 2.43. This baseline ran in a disposable Ubuntu 26.04 container with Python and the runtime libraries `zlib1g`, `libpixman-1-0`, `libglib2.0-0t64`, `libzstd1`, `libncursesw6`, `libtinfo6` and `libgcrypt20`. [Donor binary artifact](https://github.com/SemperSupra/agent-dispatch/actions/runs/46332654474/artifacts/15339185789) · [Foundry identity](https://github.com/SemperSupra/agent-dispatch/actions/runs/46338424204/artifacts/15341276754)

```sh
python3 pcas_baseline.py /path/to/tegra-qemu-system-aarch64 /path/to/new-output-directory
```

Both arms produced a FIFO GET of 1. The semaphore wrote `0xbeefcafe` when BAR1 was enabled, and the separate result sentinel and two adjacent canaries remained `0xd15ca4d0`. The harness retains both raw terminal QTest readbacks and the structured event transcripts. This establishes a device baseline without a compute result. It contains no direct QMD or code-fetch observation and qualifies neither Maxwell execution through QEMU nor guest-driver compatibility.

## Fixed compute candidate

Run `prepare_compute_donor.py` against a clean, disposable Tegra QEMU checkout at `1e835d58bbf9ad818047ceba2257f1dcbda3911b`. Build `aarch64-softmmu` using the JFL donor build configuration and record the resulting binary's SHA-256. Pass that digest to `pcas_compute.py` with the binary and a new output directory. [Donor build configuration](https://github.com/SemperSupra/agent-dispatch/blob/663c7620d0a4660e51b54784722d4d04004f3ae9/.github/workflows/cre-jfl-r3-tegraqemu.yml)

```sh
python3 prepare_compute_donor.py /path/to/disposable/donor
python3 pcas_compute.py /path/to/built/qemu-system-aarch64 /path/to/new-output-directory --sha256 EXPECTED_BUILD_SHA256
```

The candidate activates only while the machine is stopped, a QTest transport is attached, and `CRE_GPU_COMPUTE_FIXTURE=1`. It admits one fixed launch sequence and uses separate descriptor, instruction, and result guest mappings. The fixture loads operands into the emulated instruction's source registers and exports its destination value through a fixture-owned writeback. That writeback exercises QEMU's GMMU and DMA path. It does not represent a Maxwell store instruction or a driver ABI.

The harness checks two different sums and refuses plain PCAS B, a wrong QMD version, an unsupported instruction, and a read-only result page. It also verifies that leaving the opt-in unset preserves the result sentinel. Device markers record successful descriptor, instruction and operand reads and the writeback stage. QTest independently reads the result, two canaries, FIFO GET and the separate semaphore control.

The first local Ubuntu 26.04 container build produced binary SHA-256 `3236eda913697e964af9094117558b08020801f98f0e0e6f1311d716e3d78bbd`. Both admitted launches wrote the independently checked guest results `1` and `3`. All five control arms preserved the result sentinel and all seven arms preserved both canaries. The receipt SHA-256 is `cf82e691d4895ec939e7e29bea1b0fe00c0e9ac2648bb9f8df6513d090f308f8`. Execution used a network-disabled, non-root container on the existing WSL2 Docker Engine. This check covers a fixed QTest fixture on the modified donor. A guest driver, additional instructions, and a physical GPU have separate acceptance requirements.
