# Compiler-emitted Maxwell instruction witness

`witness.comp` is an original GLSL compute shader. Its inputs are two runtime `uint` values in a storage buffer. It writes their sum to a third word. The witness checks the compiler output with envytools disassembly. It does not run the full shader or require a GPU.

## Reproduce

Use Linux with GCC, G++, Meson, Ninja, Python with Mako and `distutils` compatibility, Flex, Bison, GNU M4, curl, and a source-built `envydis` from envytools revision `f102b82381f3f11cee113d16374c87091db039d9`. The sibling ISA qualification shows how to build the disassembler from that revision and verifies its source archive hash. [ISA source check](../isa/check_encodings.py)

Run from this directory, with `envydis` on `PATH`.

```sh
set -eu
scratch=$(mktemp -d)
pin=5a5afc2bae8b55409ab36ba45be63fcb73f68993
printf 'Evidence directory %s\n' "$scratch"
curl -fsSL --max-time 60 "https://codeload.github.com/devkitPro/uam/tar.gz/$pin" \
  -o "$scratch/uam.tar.gz"
printf '%s  %s\n' \
  179a9485689d7fa4e1e0e6adc5bc2de279572588e88b5394370458c026348a50 \
  "$scratch/uam.tar.gz" | sha256sum -c -
mkdir "$scratch/src"
tar -xzf "$scratch/uam.tar.gz" --strip-components=1 -C "$scratch/src"
meson setup "$scratch/build" "$scratch/src" --buildtype=release
meson compile -C "$scratch/build"
"$scratch/build/uam" -s comp -r "$scratch/witness.bin" \
  -t "$scratch/witness.tgsi" -o "$scratch/witness.dksh" witness.comp
envydis -m gm107 -i -n "$scratch/witness.bin" > "$scratch/witness.disasm"
sha256sum witness.comp "$scratch/witness.bin" "$scratch/witness.disasm"
```

Inspect the disassembly for a plain register-form `IADD` between the load and store sequence. Record its byte offset, word, and all three register operands. Scheduling words occupy the first slot of each 32-byte bundle. The full shader includes memory instructions outside the current single-instruction emulator. Preserve its complete raw code and disassembly alongside the extracted instruction witness.

## Observed result

UAM 1.1.0 built from the pinned archive on x86-64 Ubuntu 24.04 WSL with GCC 13.3.0. It emitted 128 bytes. A second invocation produced byte-identical raw code, TGSI, DKSH, and disassembly. The pinned envytools disassembler reported loads into `R2` and `R3` at `0x10` and `0x18`, `IADD R2, R2, R3` at `0x28`, and a store of `R2` at `0x30`. The raw instruction word was `0x5c10000000370202`. The emulation test passed the exact eight bytes and used the three register IDs from the independent disassembly. Four input pairs covered wraparound, ordinary addition, zero, and the high-bit boundary. A mutation from the unconditional predicate to `P6` was refused without a register write for every pair.

| File | Observed SHA-256 |
| --- | --- |
| `witness.comp` | `9fbb56f3945cc364709b4650a0317001d0711301501d89c31c9b7dc447828eaf` |
| `witness.bin` | `bb503dcf1925d848b002a609dd0ac65d5726bb3a55f0baab83479423c1f53fbf` |
| `witness.disasm` | `2b13c907b9348262f20ac0f25db4e4ac2fb39cf5252f51db9f51148652a0c62f` |
| Extracted eight-byte `IADD` | `793215ba5b89e837f9b974324c87444fa2c39dea98ac138ff8160d07c3f7fd69` |

UAM sources outside the imported Mesa tree use the upstream permissive license. Imported Mesa sources carry their own notices. This directory does not redistribute the compiler or donor source. [Pinned UAM license](https://github.com/devkitPro/uam/blob/5a5afc2bae8b55409ab36ba45be63fcb73f68993/LICENSE)
