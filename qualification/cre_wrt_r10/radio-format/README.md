# R10 88W8964 vs SD8887 firmware container structure

Use the real accepted 88W8964 451040-byte SHA and 855-load + terminating type-4 downloader record format as a positive control. Then inspect the three previously qualified public NXP `sd8887_uapsta.bin` versions with the **same parser**, without assuming they share that framing or CPU ISA.

The report distinguishes COMPLETE_DOWNLOADER_RECORDS, INCOMPLETE_OR_ALTERNATE_FRAMING, and NOT_MARVELL_8964_RECORD_START. An SD8887 negative or incompatible format result is useful and must **not** be relabeled as recovery failure. Only source-byte identities, first 4 little-endian words and bounded record metadata are retained.

This experiment does **not** prove exact stock Linksys SD8887 identity, Bluetooth capability, executable architecture, host command dispatcher, 88W8964 cross-compatibility, or physical radio behavior. A format mismatch prioritizes SDIO-specific firmware download headers and transport driver source before attempting to reuse the W8964 rehost.

Public runner, source bytes ephemeral, no vendor firmware payload uploaded, no physical device, RF, or flash actions.
