# SD8887 R08 public corpus-differential research

Three historically pinned NXP/mwifiex-firmware `sd8887_uapsta.bin` versions are compared at exact-byte and 4 KiB block level. Counts and SHA-256 hashes are produced on ephemeral public GitHub Actions runners, with a negative bit-flip control and synthetic unit tests. The firmwares themselves are **not** uploaded.

This is an actual binary-analysis experiment (unlike R02 source acquisition preflight), but it does **not** establish CPU ISA, container boundaries, boot loaders, executable entry points, OEM Linksys stock identity, SDIO commands, Bluetooth or Wi-Fi semantics. Shared block offsets are reverse-engineering candidates, not proof of executable equivalence or patches. No physical hardware, RF, firmware writes or private data.

Next gate: correlate exact stock Linksys image hash with the public NXP lineage; identify and independently validate a segment/ISA/host-cmd boundary in an offline emulator. Keep W8964 and W8887 source identities and evidence distinct.
