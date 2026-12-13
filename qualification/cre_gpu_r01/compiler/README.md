# Compiler-emitted Maxwell instruction witness

`witness.comp` is an original GLSL compute shader. Its inputs are two runtime `uint` values in a storage buffer. It writes their sum to a third word. The witness checks the compiler output with envytools disassembly. It does not run the full shader or require a GPU.

## Reproduce

Use Linux with GCC, G++, Meson, Ninja, Python 3.12 with Mako and `distutils` compatibility, Flex, Bison, GNU M4, curl, and Go with race-detector support. Run from the repository root with a new evidence directory.

```sh
python3 qualification/cre_gpu_r01/compiler/check_witness.py /tmp/maxwell-witness-evidence
```

The script verifies both source archive hashes before building UAM and envytools in scratch. It checks that two compilations agree byte for byte, then requires exactly one plain register-form `IADD` in the independent disassembly. It compares the reported offset and word with the raw code and exercises those exact eight bytes against the Go emulator. It also runs the exact emitted loads, add and store on CPU-backed memory with a caller-supplied address pair and compares the whole memory image. The constant-buffer bootstrap, scheduling and shader termination are outside that slice. The output directory retains the compiler outputs, build logs, model test log, and `receipt.json`. A passing receipt is written only after the race tests succeed.

The [Ubuntu 24.04 qualification workflow](../../../.github/workflows/cre-gpu-uam-witness.yml) runs the same script on pull requests and retains the evidence for seven days.

## Observed result

UAM 1.1.0 built from the pinned archive on x86-64 Ubuntu 24.04 WSL with GCC 13.3.0. It emitted 128 bytes. A second invocation produced byte-identical raw code, TGSI, DKSH, and disassembly. The pinned envytools disassembler reported loads into `R2` and `R3` at `0x10` and `0x18`, `IADD R2, R2, R3` at `0x28`, and a store of `R2` at `0x30`. The raw instruction word was `0x5c10000000370202`. The emulation test passed the exact eight bytes and used the three register IDs from the independent disassembly. Four input pairs covered wraparound, ordinary addition, zero, and the high-bit boundary. A mutation from the unconditional predicate to `P6` was refused without a register write for every pair.

| File | Observed SHA-256 |
| --- | --- |
| `witness.comp` | `9fbb56f3945cc364709b4650a0317001d0711301501d89c31c9b7dc447828eaf` |
| `witness.bin` | `bb503dcf1925d848b002a609dd0ac65d5726bb3a55f0baab83479423c1f53fbf` |
| `witness.disasm` | `2b13c907b9348262f20ac0f25db4e4ac2fb39cf5252f51db9f51148652a0c62f` |
| Extracted eight-byte `IADD` | `793215ba5b89e837f9b974324c87444fa2c39dea98ac138ff8160d07c3f7fd69` |

UAM sources outside the imported Mesa tree use the upstream permissive license. Imported Mesa sources carry their own notices. This directory does not redistribute the compiler or donor source. [Pinned UAM license](https://github.com/devkitPro/uam/blob/5a5afc2bae8b55409ab36ba45be63fcb73f68993/LICENSE)
