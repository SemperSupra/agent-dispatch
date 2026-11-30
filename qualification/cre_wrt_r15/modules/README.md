# R15 real WRT3200 OpenWrt ARM Linux driver ELF reverse engineering

The R14 public qualification exactly verified the official OpenWrt 25.12.5 Linksys WRT3200 sysupgrade image, the kernel 6.12.94 rootfs and four relevant ARM `.ko` binaries. This follow-up reads the **actual** modules under `lib/modules/6.12.94` and independently verifies exact hashes before disassembly metadata mining:

- `mv88e6xxx.ko`: Marvell 88E6352 DSA switch driver, SHA256 `336a98769c119710f4ac1abb492118835af4f29c3a2bb579d2be324566cbb60b`.
- `mwifiex.ko`: multi-chip Marvell/NXP WLAN host engine, SHA256 `9eee3b68f3e179b4609ab91dfcd5642dcb35c0a4f199a9125bbf52bfb3ac526b`.
- `mwifiex_sdio.ko`: SDIO host transport, SHA256 `d89f5da1c982cfb37817d919fc202b373b8b7c693e074282254a68e89c67ee34`.
- `mwlwifi.ko`: 88W8964 primary radio host driver, SHA256 `f91c60d198f4f5caa4c19614c47649baca8fb852e27730b868da5026f3a2a742`.

The public tool validates ELF32 little-endian ARM `ET_REL`, GNU ARM `.text` section size/hash and actual defined symbol names/offsets with a source-relevant shortlist. It provides direct machine-code provenance for later Ghidra/CRE driver–firmware cross-vantage experiments. **Relocatable ELF section offsets are not loaded runtime addresses.** Symbols are observations, not proof of a behavior or correspondence to a particular source commit. Mainline Linux v6.12 source alone cannot be claimed byte-identical to OpenWrt's patched 6.12.94 build.

No executable or firmware bytes are preserved in public artifacts and no virtual/physical radio or switch is contacted. A subsequent gate should match machine-code call sites and structured command buffers against real rehosted 88W8964 or 88W8887 firmware, with separate embedded-version and license provenance.
