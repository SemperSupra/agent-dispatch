# R11 actual SD8887 downloader group and address recovery

R10's public run qualified the Marvell downloader record grammar for pinned 88W8964 firmware (855 loads, terminal type 4) and all three public NXP SD8887 firmware versions. Two SD8887 revisions include a type-6 split separating two load groups.

R11 reconstructs each real public SD8887 group without persisting the source firmware bytes, records group payload SHA-256, original load address ranges, contiguity/overlap observations, candidate ARM-vector-style header bits and precise split boundaries. Strict negative fixtures reject malformed/truncated/extra-byte records.

**Evidence ceiling:** Type-6 groups are named BEFORE_SPLIT/AFTER_SPLIT and semantic identity is **UNKNOWN**; do not automatically assign Wi-Fi versus Bluetooth or assume CPU ISA solely from a leading opcode pattern. p5 has no split and may be a different packaging generation, which is an empirical observation rather than absence of Bluetooth silicon capability. Next independent work: code/ISA disassembly, source-backed transport and host dispatcher correlation, and exact WRT stock SD8887 firmware hash identity.

No physical router, RF, firmware flashing, private code publication or vendor payload artifact.
