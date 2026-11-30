# Tegra QEMU PCAS baseline

`pcas_baseline.py` runs two fresh QTest processes against the exact Tegra QEMU binary used by JFL R22. It follows the R6 GPFIFO semaphore fixture's channel, GMMU, BAR1 and readback sequence. The pushbuffers differ only in the method word for plain PCAS B (`0x0ae`) versus signaling PCAS B (`0x0af`). Each also carries the existing semaphore release as a positive control. [JFL R22](https://github.com/mark-e-deyoung/ghidra-tools/issues/26#issuecomment-7281365520) · [R6 seed fixture](https://github.com/SemperSupra/agent-dispatch/blob/9d53210b3cc8bef4f4f107f919b3a07b5e7bf9de/qualification/cre_jfl_r6/gpfifo_semaphore_probe.py)

Run the script on Linux with Python 3 and an executable copy of `tegra-qemu-system-aarch64` from the existing public artifact. It checks the binary SHA-256 before launching and requires a new output directory. The published binary needs glibc 2.43. This baseline ran in a disposable Ubuntu 26.04 container with Python and the runtime libraries `zlib1g`, `libpixman-1-0`, `libglib2.0-0t64`, `libzstd1`, `libncursesw6`, `libtinfo6` and `libgcrypt20`. [Donor binary artifact](https://github.com/SemperSupra/agent-dispatch/actions/runs/46332654474/artifacts/15339185789) · [Foundry identity](https://github.com/SemperSupra/agent-dispatch/actions/runs/46338424204/artifacts/15341276754)

```sh
python3 pcas_baseline.py /path/to/tegra-qemu-system-aarch64 /path/to/new-output-directory
```

Both arms produced a FIFO GET of 1. The semaphore wrote `0xbeefcafe` when BAR1 was enabled, and the separate result sentinel and two adjacent canaries remained `0xd15ca4d0`. The harness retains both raw terminal QTest readbacks and the structured event transcripts. This establishes a device baseline without a compute result. It contains no direct QMD or code-fetch observation and qualifies neither Maxwell execution through QEMU nor guest-driver compatibility.
