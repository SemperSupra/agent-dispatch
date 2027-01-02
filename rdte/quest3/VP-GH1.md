# Quest 3 VP-GH1 — QEMU executed-TB × Ghidra headless correlation

**Authority:** [Quest 3 DLE #28](https://github.com/mark-e-deyoung/ghidra-tools/issues/28). Shared instrumentation adoption belongs to [CRE #4](https://github.com/mark-e-deyoung/ghidra-tools/issues/4). Original Ghidra exporter ownership remains [public draft #493](https://github.com/SemperSupra/agent-dispatch/pull/493).

## Bounded question

Can a public-generated ARM64 ELF function independently named by cross `nm` and extracted by official Ghidra be observed to **actually enter** under QEMU user-mode TCG, using `-d exec,nochain` records for *executed translation-block starts* rather than `in_asm` translation-only lines?

The workcell uses public host packages and the public pinned Ghidra 12.1.4 archive; Ghidra bytes must match SHA256 `ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db`. Reuse Ghidra exporter at `SemperSupra/agent-dispatch@2ae22a7613ab068c3d0cf0e6109c0102376a95e7`, Git blob `c1a21f15f265ad07dd054652a54c4b18f2374e71`. The branch is separate from ongoing VP-GDB1 full-system GDB/QMP/UART sensor work. The native job runs on standard public `ubuntu-24.04` GitHub Actions, not private or paid CI.

## Audiences and supported use

Humans: inspect the PR workflow, source and DLE; locally run `python3 rdte/quest3/vpgh1_qemu_ghidra_tb.py --help` or `selftest` without donor binaries. Automation: run the bounded `run` command with exactly the Ghidra home, original pinned Java exporter and a new output directory; consume `receipt.json` schema `quest3-vpgh1-qemu-ghidra/v1`. Agents: same authority, input limits and JSON output; absent, malformed, contradictory or incomplete evidence fails closed. No general arbitrary-firmware input or execution service is provided.

## Evidence contract

- Original public synthetic ELF source is embedded; compilation produces unstripped non-PIE ARM64 ET_EXEC. Cross `nm` independently supplies its named function address and size. Ghidra independently exports function intervals and entry, not program bytes.
- QEMU linux-user TCG is a **separate process** running the synthetic ARM64 binary; `-d exec,nochain` produces executed TB records. An `in_asm` translation line alone is deliberately ignored. The raw executed-TB log must contain the exact independently measured function **entry PC**, not just a neighboring address.
- `receipt.json`, original **public synthetic** `synthetic-arm64.elf`, original `nm.txt`, `qemu-executed-tbs.log`, `ghidra-export.json` and synthetic guest stdout are retained as a native run artifact. The four source/data hash comparisons run in a separate process; vendor/production images must never enter this public fixture. Missing evidence is not promoted by a green checkout or source-only host selftest.
- `selftest` exercises one positive and adversarial parser refusals, including unobserved translation, absent entry PC, duplicate static function, malformed Ghidra ranges and false format/entry.

## Explicit non-claims and next gate

This is **not** QEMU full-system boot, live Ghidra Debugger/Trace RMI, QMP, Quest 3 firmware/Android, MMIO/IRQ/DMA, hardware equality, device identity, per-instruction execution count, or causal attribution. Ghidra describes a static function; QEMU shows that a TB started at its entry, not that every path or instruction executed. Separate VP-GDB1 owns system-level GDB/QMP/UART correlation; its results are not merged here. The next independent qualification is raw ZIP replay of this exact native run and a shared evidence consumer in the existing CRE/Observatory lane after its owners accept the interface. Do not merge this historical workcell as a product module solely because native CI succeeds.
