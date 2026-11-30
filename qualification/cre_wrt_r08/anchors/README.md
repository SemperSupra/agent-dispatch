# R08 SD8887 short-span exact-anchor follow-on

Previous independently qualified public binary analysis found no common **aligned 4 KiB byte-identical blocks** among the 3 pinned SD8887 NXP firmware revisions. This workcell tests for **unaligned/repositioned 32-byte identical anchors** with a bounded rolling hash and explicit byte verification; extends matching ranges at most 8192 bytes on each side.

Outcomes are **nonexhaustive exact-byte observations**, not executable-code equivalence or ISA disassembly. Low-diversity padding is excluded, and candidate extension is limited to 1200 matches per pair to protect public runners. This can identify smaller shared fragments that a 4 KiB block matcher misses, but absence of matches does not prove absence of code reuse.

Each source must match the R08 accepted SHA256 and size before any analysis. Firmware blobs are held in memory; only derived metadata and source identities reach the public artifact. Stock WRT SD8887 blob identity is still unknown. Next acceptance: candidate segments corroborated by instruction-set decoding and driver ABI cross-reference, with independently falsifiable evidence.
